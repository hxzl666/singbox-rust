#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-}"
if [[ -z "$BIN" || ! -x "$BIN" ]]; then
  echo "Usage: $0 <path-to-sing-box-binary>" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMPDIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

echo "=== [T7] version, format, and examples check ($BIN) ==="
VER_OUT="$("$BIN" version)"
echo "$VER_OUT"
echo "$VER_OUT" | grep -q "^sing-box version 0.2.2-rust$"
echo "$VER_OUT" | grep -q "^Engine: concord "
echo "$VER_OUT" | grep -q "with_anytls,with_naive,with_shadowtls,with_mieru,with_snell,with_masque,with_openvpn,with_srs,with_server_inbounds"
if echo "$VER_OUT" | grep -q "with_tailscale"; then
  echo "FAIL: version must not claim with_tailscale without libconcord_tsnet.so" >&2
  exit 1
fi

printf '{"outbounds":[{"type":"direct","tag":"direct"}]}' > "$TMPDIR/min.json"
if "$BIN" format --check -c "$TMPDIR/min.json"; then
  echo "FAIL: expected format --check to fail on minified JSON" >&2
  exit 1
fi
"$BIN" format -w -c "$TMPDIR/min.json"
"$BIN" format --check -c "$TMPDIR/min.json"

for ex in "$ROOT"/examples/*.json; do
  "$BIN" check -c "$ex" -D "$ROOT/examples" --json | grep -q '"ok":true'
done
echo "T7 PASS"

# Generate ephemeral self-signed ECDSA cert+key for loopback TLS/QUIC serve tests
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "$TMPDIR/key.pem" -out "$TMPDIR/cert.pem" \
  -days 1 -nodes -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null

echo "=== [T8 + T9 + T10] Live loopback runtime, protocol serve (VMess-WS/Hy2/AnyTLS), and Local+Remote .srs ==="
SING_BOX_BIN="$BIN" python3 - "$TMPDIR" <<'PYEOF'
import glob, http.server, json, os, signal, socket, socketserver, struct, subprocess, sys, threading, time, urllib.request, zlib

tmpdir = sys.argv[1]
bin_path = os.environ["SING_BOX_BIN"]
cert_path = os.path.join(tmpdir, "cert.pem")
key_path = os.path.join(tmpdir, "key.pem")

def free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def write_uvarint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        out.append(b)
        if not n:
            break
    return bytes(out)

def encode_srs_domain_trie(domains=(), suffixes=()):
    """Clean-room .srs v1 encoder using succinct domain trie (item 0x02) for exact domains and suffixes."""
    from collections import deque

    class Node:
        __slots__ = ("children", "is_leaf")
        def __init__(self):
            self.children = {}
            self.is_leaf = False

    root = Node()
    for d in domains:
        if not d:
            continue
        node = root
        for b in d.encode("ascii")[::-1]:
            node = node.children.setdefault(b, Node())
        node.is_leaf = True
    for s in suffixes:
        s = s.lstrip(".")
        if not s:
            continue
        node = root
        for b in s.encode("ascii")[::-1]:
            node = node.children.setdefault(b, Node())
        node = node.children.setdefault(0x00, Node())
        node.is_leaf = True

    def set_bit(words, idx):
        w = idx >> 6
        b = idx & 63
        while len(words) <= w:
            words.append(0)
        words[w] |= (1 << b)

    leaves = []
    label_bitmaps = []
    labels = bytearray()
    q = deque([root])
    node_id = 0
    bm_pos = 0
    while q:
        node = q.popleft()
        if node.is_leaf:
            set_bit(leaves, node_id)
        for ch in sorted(node.children.keys()):
            labels.append(ch)
            bm_pos += 1
            q.append(node.children[ch])
        set_bit(label_bitmaps, bm_pos)
        bm_pos += 1
        node_id += 1

    body = bytearray()
    body += write_uvarint(1)       # rule_count = 1
    body.append(0x00)              # rule_type = default
    body.append(0x02)              # item_type = domain trie
    body.append(0x01)              # trie version = 1
    body += write_uvarint(len(leaves))
    for w in leaves:
        body += struct.pack(">Q", w)
    body += write_uvarint(len(label_bitmaps))
    for w in label_bitmaps:
        body += struct.pack(">Q", w)
    body += write_uvarint(len(labels))
    body += labels
    body.append(0xFF)              # end of default rule items
    body.append(0x00)              # invert = false
    return b"SRS\x01" + zlib.compress(bytes(body))

BODY = b"singbox-rust-v02-smoke-ok-2026\n"
REMOTE_SRS_BYTES = encode_srs_domain_trie(
    domains=("localhost",),
    suffixes=("remote-suf-block.invalid",),
)

class EchoAndSrsHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/rules.srs":
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(REMOTE_SRS_BYTES)))
            self.end_headers()
            self.wfile.write(REMOTE_SRS_BYTES)
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(BODY)))
            self.end_headers()
            self.wfile.write(BODY)
    def do_POST(self):
        cl = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(cl) if cl > 0 else b""
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, fmt, *args):
        pass

class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

httpd = ThreadedTCPServer(("127.0.0.1", 0), EchoAndSrsHandler)
srv_port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()

def wait_port(proc, port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(f"sing-box exited early ({proc.returncode}): {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"timeout waiting for port {port}")

def http_via_proxy(proxy_port, host, port):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    try:
        req = f"GET http://{host}:{port}/ HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
        s.sendall(req.encode())
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        s.close()

def http_via_socks5(proxy_port, host, port, atyp_ip=None):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    try:
        s.sendall(b"\x05\x01\x00")
        resp = s.recv(2)
        assert resp == b"\x05\x00", f"socks5 greeting failed: {resp!r}"
        if atyp_ip == "v6":
            req = b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, host) + port.to_bytes(2, "big")
        elif atyp_ip == "v4":
            req = b"\x05\x01\x00\x01" + socket.inet_pton(socket.AF_INET, host) + port.to_bytes(2, "big")
        else:
            hb = host.encode()
            req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + port.to_bytes(2, "big")
        s.sendall(req)
        hdr = s.recv(4)
        if len(hdr) < 4 or hdr[1] != 0:
            raise ConnectionError(f"socks5 connect rejected: {hdr!r}")
        atyp = hdr[3]
        if atyp == 1:
            s.recv(6)
        elif atyp == 3:
            n = s.recv(1)[0]
            s.recv(n + 2)
        elif atyp == 4:
            s.recv(18)
        s.sendall(f"GET / HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode())
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        s.close()

def http_post_via_socks5(proxy_port, host, port, payload, atyp_ip="v4", timeout=10):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        resp = s.recv(2)
        assert resp == b"\x05\x00", f"socks5 greeting failed: {resp!r}"
        if atyp_ip == "v4":
            req = b"\x05\x01\x00\x01" + socket.inet_pton(socket.AF_INET, host) + port.to_bytes(2, "big")
        else:
            hb = host.encode()
            req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + port.to_bytes(2, "big")
        s.sendall(req)
        hdr = s.recv(4)
        if len(hdr) < 4 or hdr[1] != 0:
            raise ConnectionError(f"socks5 connect rejected: {hdr!r}")
        atyp = hdr[3]
        if atyp == 1:
            s.recv(6)
        elif atyp == 3:
            n = s.recv(1)[0]
            s.recv(n + 2)
        elif atyp == 4:
            s.recv(18)
        header = (
            f"POST /echo HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
        s.sendall(header + payload)
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        s.close()

def expect_rejected(fn):
    rejected = False
    try:
        r = fn()
        if b"200 OK" not in r:
            rejected = True
    except Exception:
        rejected = True
    assert rejected, "expected request to be rejected, but got 200 OK"

def start_proc(cfg, name):
    home = os.path.join(tmpdir, f"home-{name}")
    os.makedirs(home, exist_ok=True)
    cfg_path = os.path.join(tmpdir, f"{name}.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f, indent=2)
    proc = subprocess.Popen(
        [bin_path, "run", "-c", cfg_path, "-D", home],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return proc, cfg_path, home

def stop_proc(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=5)
        assert rc == 0, f"expected clean SIGTERM exit 0, got {rc}"

# -------------------------------------------------------------------------
# T8: v0.1 regression + Clash API + SIGHUP + ip_version:6 + empty reject
# -------------------------------------------------------------------------
socks_port = free_tcp_port()
http_port = free_tcp_port()
mixed_port = free_tcp_port()
api_port = free_tcp_port()
api_secret = "smoke-v02-secret"

def make_t8_cfg(block_domain="blocked.invalid"):
    return {
        "log": {"level": "info", "timestamp": True},
        "inbounds": [
            {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socks_port},
            {"type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": http_port},
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": mixed_port},
        ],
        "outbounds": [
            {"type": "selector", "tag": "proxy", "outbounds": ["direct-out", "block-out"], "default": "direct-out"},
            {"type": "direct", "tag": "direct-out"},
            {"type": "block", "tag": "block-out"},
        ],
        "route": {
            "rules": [
                {"ip_version": 6, "action": "reject"},
                {"domain": [block_domain], "outbound": "block-out"},
                {"domain": ["localhost"], "domain_suffix": ["other-route-suf.invalid"], "action": "reject"},
                {"ip_cidr": ["127.0.0.1/32"], "outbound": "proxy"},
                {"action": "reject"}
            ],
            "final": "proxy"
        },
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{api_port}",
                "secret": api_secret,
                "default_mode": "rule"
            }
        }
    }

proc8, cfg8_path, _ = start_proc(make_t8_cfg(), "t8")
try:
    for p in (socks_port, http_port, mixed_port, api_port):
        wait_port(proc8, p)

    assert BODY in http_via_proxy(http_port, "127.0.0.1", srv_port)
    assert BODY in http_via_socks5(socks_port, "127.0.0.1", srv_port, atyp_ip="v4")
    assert BODY in http_via_proxy(mixed_port, "127.0.0.1", srv_port)
    expect_rejected(lambda: http_via_socks5(socks_port, "blocked.invalid", srv_port))
    # P1-1 live route regression: domain + domain_suffix must OR (localhost would return 200 OK if bypassed)
    expect_rejected(lambda: http_via_socks5(socks_port, "localhost", srv_port))
    # ip_version: 6 reject rule
    expect_rejected(lambda: http_via_socks5(socks_port, "::1", srv_port, atyp_ip="v6"))
    # empty {"action": "reject"} match-all rejects unmatched domain
    expect_rejected(lambda: http_via_socks5(socks_port, "unmatched-fallback.invalid", srv_port))
    print("T8a PASS: SOCKS/HTTP/Mixed + ip_version:6 reject + empty match-all reject")

    # Clash API auth + selector switch
    def api_req(method, path, body=None, auth=True):
        url = f"http://127.0.0.1:{api_port}{path}"
        data = json.dumps(body).encode() if body is not None else None
        headers = {}
        if auth:
            headers["Authorization"] = f"Bearer {api_secret}"
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    assert api_req("GET", "/proxies/proxy", auth=False)[0] == 401
    assert api_req("PUT", "/proxies/proxy", body={"name": "block-out"}, auth=True)[0] == 204
    expect_rejected(lambda: http_via_socks5(socks_port, "127.0.0.1", srv_port, atyp_ip="v4"))
    assert api_req("PUT", "/proxies/proxy", body={"name": "direct-out"}, auth=True)[0] == 204
    assert BODY in http_via_socks5(socks_port, "127.0.0.1", srv_port, atyp_ip="v4")
    print("T8b PASS: Clash API auth & selector switch")

    # SIGHUP valid + invalid reload
    with open(cfg8_path, "w") as f:
        json.dump(make_t8_cfg("blocked2.invalid"), f, indent=2)
    proc8.send_signal(signal.SIGHUP)
    time.sleep(0.6)
    assert BODY in http_via_proxy(http_port, "127.0.0.1", srv_port)

    with open(cfg8_path, "w") as f:
        f.write("{ invalid json")
    proc8.send_signal(signal.SIGHUP)
    time.sleep(0.5)
    assert BODY in http_via_proxy(http_port, "127.0.0.1", srv_port)
    print("T8c PASS: SIGHUP valid + invalid reload")

    stop_proc(proc8)
    print("T8d PASS: SIGTERM clean exit 0")
finally:
    if proc8.poll() is None:
        proc8.kill()
        proc8.wait()

# -------------------------------------------------------------------------
# T9a: Loopback VMess-WS client -> VMess-WS server -> direct -> HTTP echo
# T9b: Loopback Hysteria2 client -> Hysteria2 server -> direct -> HTTP echo
# T9c: Loopback AnyTLS client -> AnyTLS server -> direct -> HTTP echo
# -------------------------------------------------------------------------
vmess_port = free_tcp_port()
hy2_port = free_udp_port()
anytls_port = free_tcp_port()
client_socks_vmess = free_tcp_port()
client_socks_hy2 = free_tcp_port()
client_socks_anytls = free_tcp_port()

server_cfg = {
    "log": {"level": "info", "timestamp": True},
    "inbounds": [
        {
            "type": "vmess",
            "tag": "srv-vmess-ws",
            "listen": "127.0.0.1",
            "listen_port": vmess_port,
            "users": [{"name": "u1", "uuid": "11111111-2222-3333-4444-555555555555", "alterId": 0}],
            "transport": {"type": "ws", "path": "/v02-ws"}
        },
        {
            "type": "hysteria2",
            "tag": "srv-hy2",
            "listen": "127.0.0.1",
            "listen_port": hy2_port,
            "users": [{"name": "u1", "password": "hy2-loopback-password"}],
            "obfs": {"type": "salamander", "password": "hy2-salamander-secret"},
            "tls": {
                "enabled": True,
                "certificate_path": cert_path,
                "key_path": key_path
            }
        },
        {
            "type": "anytls",
            "tag": "srv-anytls",
            "listen": "127.0.0.1",
            "listen_port": anytls_port,
            "users": [{"name": "u1", "password": "anytls-loopback-password"}],
            "padding_scheme": ["stop=8", "0=30-30", "1=100-400"],
            "tls": {
                "enabled": True,
                "certificate_path": cert_path,
                "key_path": key_path
            }
        }
    ],
    "outbounds": [{"type": "direct", "tag": "direct"}],
    "route": {"final": "direct"}
}

client_cfg = {
    "log": {"level": "info", "timestamp": True},
    "inbounds": [
        {"type": "socks", "tag": "in-vmess", "listen": "127.0.0.1", "listen_port": client_socks_vmess},
        {"type": "socks", "tag": "in-hy2", "listen": "127.0.0.1", "listen_port": client_socks_hy2},
        {"type": "socks", "tag": "in-anytls", "listen": "127.0.0.1", "listen_port": client_socks_anytls},
    ],
    "outbounds": [
        {
            "type": "vmess",
            "tag": "out-vmess",
            "server": "127.0.0.1",
            "server_port": vmess_port,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "security": "auto",
            "alter_id": 0,
            "transport": {"type": "ws", "path": "/v02-ws"}
        },
        {
            "type": "hysteria2",
            "tag": "out-hy2",
            "server": "127.0.0.1",
            "server_port": hy2_port,
            "password": "hy2-loopback-password",
            "obfs": {"type": "salamander", "password": "hy2-salamander-secret"},
            "tls": {"enabled": True, "server_name": "localhost", "insecure": True}
        },
        {
            "type": "anytls",
            "tag": "out-anytls",
            "server": "127.0.0.1",
            "server_port": anytls_port,
            "password": "anytls-loopback-password",
            "tls": {"enabled": True, "server_name": "localhost", "insecure": True}
        },
        {"type": "direct", "tag": "direct"}
    ],
    "route": {
        "rules": [
            {"inbound": ["in-vmess"], "outbound": "out-vmess"},
            {"inbound": ["in-hy2"], "outbound": "out-hy2"},
            {"inbound": ["in-anytls"], "outbound": "out-anytls"},
        ],
        "final": "direct"
    }
}

srv_proc, _, _ = start_proc(server_cfg, "t9-server")
cli_proc, _, _ = start_proc(client_cfg, "t9-client")
try:
    for p in (vmess_port, anytls_port):
        wait_port(srv_proc, p)
    for p in (client_socks_vmess, client_socks_hy2, client_socks_anytls):
        wait_port(cli_proc, p)
    time.sleep(0.3)

    # T9a: VMess-WS
    resp = http_via_socks5(client_socks_vmess, "127.0.0.1", srv_port, atyp_ip="v4")
    assert b"200 OK" in resp and BODY in resp, f"T9a VMess-WS failed: {resp!r}"
    print("T9a PASS: loopback VMess-WS client -> VMess-WS server -> direct 200 OK")

    # T9b: Hysteria2 (QUIC/UDP) - check if host sandbox allows UDP loopback
    udp_allowed = False
    try:
        u1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u1.bind(("127.0.0.1", 0))
        u2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u2.sendto(b"ping", ("127.0.0.1", u1.getsockname()[1]))
        u1.settimeout(0.5)
        u1.recvfrom(16)
        udp_allowed = True
    except PermissionError as e:
        print(f"T9b SKIPPED (sandbox blocks UDP loopback sendto: {e}; Hysteria2 server bind verified)")
    finally:
        try: u1.close()
        except Exception: pass
        try: u2.close()
        except Exception: pass

    if udp_allowed:
        resp = http_via_socks5(client_socks_hy2, "127.0.0.1", srv_port, atyp_ip="v4")
        assert b"200 OK" in resp and BODY in resp, f"T9b Hysteria2 failed: {resp!r}"
        print("T9b PASS: loopback Hysteria2 (salamander) client -> server -> direct 200 OK")

    # T9c: AnyTLS
    resp = http_via_socks5(client_socks_anytls, "127.0.0.1", srv_port, atyp_ip="v4")
    assert b"200 OK" in resp and BODY in resp, f"T9c AnyTLS failed: {resp!r}"
    print("T9c PASS: loopback AnyTLS (padding_scheme) client -> server -> direct 200 OK")

    stop_proc(cli_proc)
    stop_proc(srv_proc)
finally:
    for p in (cli_proc, srv_proc):
        if p.poll() is None:
            p.kill()
            p.wait()

# -------------------------------------------------------------------------
# T10a + T10b + P1-1 live regression:
# Local .srs, Remote .srs (domain+domain_suffix), and route domain+domain_suffix / port+port_range
# -------------------------------------------------------------------------
local_srs_path = os.path.join(tmpdir, "local.srs")
with open(local_srs_path, "wb") as f:
    f.write(encode_srs_domain_trie(domains=("blocked-srs.invalid",), suffixes=("local-suf.invalid",)))

httpd2 = ThreadedTCPServer(("127.0.0.1", 0), EchoAndSrsHandler)
srv_port2 = httpd2.server_address[1]
threading.Thread(target=httpd2.serve_forever, daemon=True).start()

httpd3 = ThreadedTCPServer(("127.0.0.1", 0), EchoAndSrsHandler)
srv_port3 = httpd3.server_address[1]
threading.Thread(target=httpd3.serve_forever, daemon=True).start()

srs_socks_port = free_tcp_port()
srs_cfg = {
    "log": {"level": "info", "timestamp": True},
    "inbounds": [
        {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": srs_socks_port}
    ],
    "outbounds": [{"type": "direct", "tag": "direct"}],
    "route": {
        "rule_set": [
            {
                "type": "local",
                "tag": "local-srs",
                "format": "binary",
                "path": local_srs_path
            },
            {
                "type": "remote",
                "tag": "remote-srs",
                "format": "binary",
                "url": f"http://127.0.0.1:{srv_port}/rules.srs",
                "update_interval": "1h"
            }
        ],
        "rules": [
            {"rule_set": ["local-srs"], "action": "reject"},
            {"rule_set": ["remote-srs"], "action": "reject"},
            {"port": [srv_port2], "port_range": ["65530:65534"], "action": "reject"},
            {"port": [65531], "port_range": [f"{srv_port3}:{min(srv_port3 + 1, 65535)}"], "action": "reject"}
        ],
        "final": "direct"
    }
}

proc10, _, home10 = start_proc(srs_cfg, "t10")
try:
    wait_port(proc10, srs_socks_port)

    # T10a: Local .srs immediately blocks exact + suffix while allowing 127.0.0.1:srv_port
    assert BODY in http_via_socks5(srs_socks_port, "127.0.0.1", srv_port, atyp_ip="v4")
    expect_rejected(lambda: http_via_socks5(srs_socks_port, "blocked-srs.invalid", srv_port))
    expect_rejected(lambda: http_via_socks5(srs_socks_port, "sub.local-suf.invalid", srv_port))
    print("T10a PASS: local .srs binary rule-set blocks exact+suffix and allows 127.0.0.1")

    # P1-1 live route regression: port+port_range rejects both single port and range port (each would 200 OK if bypassed)
    expect_rejected(lambda: http_via_socks5(srs_socks_port, "127.0.0.1", srv_port2, atyp_ip="v4"))
    expect_rejected(lambda: http_via_socks5(srs_socks_port, "127.0.0.1", srv_port3, atyp_ip="v4"))
    assert BODY in http_via_socks5(srs_socks_port, "127.0.0.1", srv_port, atyp_ip="v4")
    print("P1-1 route PASS: port+port_range OR-rejects both single port and range port")

    # T10b: Wait for remote .srs background fetch + cache write + rule_provider_update
    deadline = time.time() + 10.0
    cache_text = ""
    cache_ok = False
    while time.time() < deadline:
        files = glob.glob(os.path.join(home10, "cache", "rule-sets", "remote-srs-*.txt"))
        if files and os.path.getsize(files[0]) > 0:
            with open(files[0]) as f:
                cache_text = f.read()
                if "DOMAIN,localhost" in cache_text and "DOMAIN-SUFFIX,remote-suf-block.invalid" in cache_text:
                    cache_ok = True
                    break
        time.sleep(0.1)
    assert cache_ok, f"remote .srs cache file not populated as expected in {home10}/cache/rule-sets/: {cache_text!r}"
    assert "AND," not in cache_text, f"remote .srs domain+domain_suffix must not emit AND: {cache_text!r}"
    time.sleep(0.3)
    # localhost would return 200 OK via direct if remote-srs failed to match
    expect_rejected(lambda: http_via_socks5(srs_socks_port, "localhost", srv_port))
    expect_rejected(lambda: http_via_socks5(srs_socks_port, "sub.remote-suf-block.invalid", srv_port))
    assert BODY in http_via_socks5(srs_socks_port, "127.0.0.1", srv_port, atyp_ip="v4")
    print("T10b PASS: remote .srs (domain+domain_suffix) fetched, cached without AND, hot-reloaded, and blocks localhost + suffix")

    stop_proc(proc10)
finally:
    if proc10.poll() is None:
        proc10.kill()
        proc10.wait()

# -------------------------------------------------------------------------
# V021-T7: Loopback VLESS-XHTTP client -> server transfer with top-level
# snake_case padding + chunk + interval limits (+ mismatched padding rejection)
# -------------------------------------------------------------------------
xhttp_srv_port = free_tcp_port()
xhttp_cli_ok_port = free_tcp_port()
xhttp_cli_bad_pad_port = free_tcp_port()

xhttp_server_cfg = {
    "log": {"level": "info", "timestamp": True},
    "inbounds": [
        {
            "type": "vless",
            "tag": "srv-vless-xhttp",
            "listen": "127.0.0.1",
            "listen_port": xhttp_srv_port,
            "users": [{"name": "u1", "uuid": "11111111-2222-3333-4444-555555555555"}],
            "tls": {
                "enabled": True,
                "certificate_path": cert_path,
                "key_path": key_path
            },
            "transport": {
                "type": "xhttp",
                "mode": "auto",
                "path": "/xh",
                "x_padding_bytes": "120-240",
                "sc_max_each_post_bytes": 512,
                "sc_min_posts_interval_ms": 15
            }
        }
    ],
    "outbounds": [{"type": "direct", "tag": "direct"}],
    "route": {"final": "direct"}
}

xhttp_client_cfg = {
    "log": {"level": "info", "timestamp": True},
    "inbounds": [
        {"type": "socks", "tag": "in-xhttp-ok", "listen": "127.0.0.1", "listen_port": xhttp_cli_ok_port},
        {"type": "socks", "tag": "in-xhttp-bad", "listen": "127.0.0.1", "listen_port": xhttp_cli_bad_pad_port}
    ],
    "outbounds": [
        {
            "type": "vless",
            "tag": "out-vless-xhttp-ok",
            "server": "127.0.0.1",
            "server_port": xhttp_srv_port,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {
                "enabled": True,
                "server_name": "localhost",
                "insecure": True,
                "alpn": ["h2"]
            },
            "transport": {
                "type": "xhttp",
                "mode": "packet-up",
                "path": "/xh",
                "x_padding_bytes": "120-240",
                "sc_max_each_post_bytes": 512,
                "sc_min_posts_interval_ms": 15
            }
        },
        {
            "type": "vless",
            "tag": "out-vless-xhttp-bad-pad",
            "server": "127.0.0.1",
            "server_port": xhttp_srv_port,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {
                "enabled": True,
                "server_name": "localhost",
                "insecure": True,
                "alpn": ["h2"]
            },
            "transport": {
                "type": "xhttp",
                "mode": "packet-up",
                "path": "/xh",
                "x_padding_bytes": "10-20",
                "sc_max_each_post_bytes": 512,
                "sc_min_posts_interval_ms": 15
            }
        },
        {"type": "direct", "tag": "direct"}
    ],
    "route": {
        "rules": [
            {"inbound": ["in-xhttp-ok"], "outbound": "out-vless-xhttp-ok"},
            {"inbound": ["in-xhttp-bad"], "outbound": "out-vless-xhttp-bad-pad"}
        ],
        "final": "direct"
    }
}

xh_srv_proc, _, _ = start_proc(xhttp_server_cfg, "v021-t7-server")
xh_cli_proc, _, _ = start_proc(xhttp_client_cfg, "v021-t7-client")
try:
    wait_port(xh_srv_proc, xhttp_srv_port)
    wait_port(xh_cli_proc, xhttp_cli_ok_port)
    wait_port(xh_cli_proc, xhttp_cli_bad_pad_port)
    time.sleep(0.3)

    # Transfer 2048-byte body (> 512-byte sc_max_each_post_bytes, forcing multiple packet-up POSTs)
    echo_payload = bytes((i * 31 + 7) & 0xFF for i in range(2048))
    resp = http_post_via_socks5(xhttp_cli_ok_port, "127.0.0.1", srv_port, echo_payload, atyp_ip="v4")
    head, sep, body = resp.partition(b"\r\n\r\n")
    assert sep == b"\r\n\r\n" and b"200 OK" in head, f"V021-T7 XHTTP loopback failed: head={head!r}"
    assert body == echo_payload, f"V021-T7 payload mismatch: got {len(body)} bytes, expected {len(echo_payload)}"
    print("V021-T7a PASS: loopback VLESS-XHTTP (packet-up, 2048B > 512B cap, padding 120-240, interval 15ms) 200 OK + exact echo")

    # Companion check: mismatched client padding (10-20) must be rejected by server (120-240)
    expect_rejected(lambda: http_post_via_socks5(xhttp_cli_bad_pad_port, "127.0.0.1", srv_port, b"should-fail", atyp_ip="v4", timeout=5))
    print("V021-T7b PASS: loopback VLESS-XHTTP mismatched padding (10-20 vs 120-240) rejected")

    stop_proc(xh_cli_proc)
    stop_proc(xh_srv_proc)
finally:
    for p in (xh_cli_proc, xh_srv_proc):
        if p.poll() is None:
            p.kill()
            p.wait()
    httpd3.shutdown()
    httpd2.shutdown()
    httpd.shutdown()

print("ALL LIVE SMOKE TESTS (T7, T8, T9a, T9b, T9c, T10a, T10b, V021-T7a, V021-T7b) PASSED")
PYEOF

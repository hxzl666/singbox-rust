#!/usr/bin/env python3
"""XHTTP interop matrix: this kernel <-> Xray-core, both directions.

Usage: interop_xhttp.py <ours-binary> <xray-binary> [case-filter]
Each case: socks-in -> vless+xhttp (client) -> vless+xhttp (server)
-> direct/freedom -> local HTTP echo target. Verified by curl
through the socks proxy fetching a known payload (GET + POST echo).
"""
import json, os, subprocess, sys, tempfile, time, signal, socket

OURS = sys.argv[1]
XRAY = sys.argv[2]
FILTER = sys.argv[3] if len(sys.argv) > 3 else ""
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PAYLOAD = "xhttp-interop-payload-" + "y" * 5000

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p

def gen_cert(d):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout",
                    f"{d}/key.pem", "-out", f"{d}/cert.pem", "-days", "2",
                    "-nodes", "-subj", "/CN=localhost"],
                   check=True, capture_output=True)
    return open(f"{d}/cert.pem").read(), open(f"{d}/key.pem").read()

def xray_reality_keys():
    out = subprocess.run([XRAY, "x25519"], capture_output=True, text=True).stdout
    priv = pub = None
    for line in out.splitlines():
        if "Private" in line: priv = line.split(":")[-1].strip()
        if "Public" in line or "Password" in line: pub = line.split(":")[-1].strip()
    return priv, pub

def ours_server(port, transport, tls):
    return {"log": {"level": "warn"}, "inbounds": [{
        "type": "vless", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
        "users": [{"uuid": UUID}], "transport": transport, "tls": tls}],
        "outbounds": [{"type": "direct", "tag": "direct"}]}

def ours_client(socks, port, transport, tls):
    return {"log": {"level": "warn"}, "inbounds": [{
        "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socks}],
        "outbounds": [{"type": "vless", "tag": "out", "server": "127.0.0.1",
                       "server_port": port, "uuid": UUID,
                       "transport": transport, "tls": tls},
                      {"type": "direct", "tag": "direct"}],
        "route": {"final": "out"}}

def xray_server(port, xhttp, security, tls_settings=None, reality_settings=None):
    stream = {"method": "xhttp", "security": security, "xhttpSettings": xhttp}
    if tls_settings: stream["tlsSettings"] = tls_settings
    if reality_settings: stream["realitySettings"] = reality_settings
    return {"log": {"loglevel": "warning"}, "inbounds": [{
        "listen": "127.0.0.1", "port": port, "protocol": "vless",
        "settings": {"clients": [{"id": UUID}], "decryption": "none"},
        "streamSettings": stream}],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]}

def xray_client(socks, port, xhttp, security, tls_settings=None, reality_settings=None):
    stream = {"method": "xhttp", "security": security, "xhttpSettings": xhttp}
    if tls_settings: stream["tlsSettings"] = tls_settings
    if reality_settings: stream["realitySettings"] = reality_settings
    return {"log": {"loglevel": "warning"}, "inbounds": [{
        "listen": "127.0.0.1", "port": socks, "protocol": "socks",
        "settings": {"udp": True}}],
        "outbounds": [{"protocol": "vless", "tag": "out",
                       "settings": {"address": "127.0.0.1", "port": port,
                                    "id": UUID, "encryption": "none"},
                       "streamSettings": stream}]}

def run_case(name, server_cmd, server_cfg, client_cmd, client_cfg, target_port, d):
    if FILTER and FILTER not in name:
        return None
    sp = os.path.join(d, name + "-srv.json"); cp = os.path.join(d, name + "-cli.json")
    json.dump(server_cfg, open(sp, "w")); json.dump(client_cfg, open(cp, "w"))
    socks = client_cfg["inbounds"][0].get("listen_port") or client_cfg["inbounds"][0]["port"]
    procs = []
    try:
        procs.append(subprocess.Popen(server_cmd(sp), stdout=open(sp + ".log", "w"),
                                      stderr=subprocess.STDOUT))
        time.sleep(0.7)
        procs.append(subprocess.Popen(client_cmd(cp), stdout=open(cp + ".log", "w"),
                                      stderr=subprocess.STDOUT))
        time.sleep(0.7)
        for p in procs:
            if p.poll() is not None:
                raise RuntimeError(f"process exited rc={p.returncode}")
        # GET
        out = subprocess.run(["curl", "-s", "--max-time", "20", "--socks5-hostname",
                              f"127.0.0.1:{socks}", f"http://127.0.0.1:{target_port}/echo"],
                             capture_output=True, text=True)
        if PAYLOAD not in out.stdout:
            raise RuntimeError(f"GET mismatch rc={out.returncode} got={out.stdout[:120]!r} err={out.stderr[:200]}")
        # POST 200KB echo
        big = "z" * 200000
        out = subprocess.run(["curl", "-s", "--max-time", "30", "--socks5-hostname",
                              f"127.0.0.1:{socks}", "--data-binary", "@-",
                              f"http://127.0.0.1:{target_port}/echo"],
                             input=big, capture_output=True, text=True)
        if out.stdout != big:
            raise RuntimeError(f"POST mismatch rc={out.returncode} len={len(out.stdout)}")
        print(f"PASS {name}", flush=True)
        return True
    except Exception as e:
        print(f"FAIL {name}: {e}", flush=True)
        for f in (sp + ".log", cp + ".log"):
            try:
                tail = open(f).read()[-1500:]
                print(f"--- {f}\n{tail}", flush=True)
            except Exception:
                pass
        return False
    finally:
        for p in procs:
            try: p.send_signal(signal.SIGTERM)
            except Exception: pass
        for p in procs:
            try: p.wait(timeout=5)
            except Exception: p.kill()

def udp_ok():
    import socket as s
    try:
        a=s.socket(s.AF_INET,s.SOCK_DGRAM); a.bind(("127.0.0.1",0))
        b=s.socket(s.AF_INET,s.SOCK_DGRAM); b.sendto(b"probe",a.getsockname())
        a.settimeout(0.5); return a.recvfrom(16)[0]==b"probe"
    except Exception:
        return False

def main():
    d = tempfile.mkdtemp(prefix="xhttp-interop-")
    cert, key = gen_cert(d)
    import base64, hashlib
    der = subprocess.run(["openssl", "x509", "-in", f"{d}/cert.pem", "-outform", "DER"],
                         capture_output=True, check=True).stdout
    pcs = hashlib.sha256(der).hexdigest()
    globals()["PCS"] = pcs
    # HTTP echo target
    target_port = free_port()
    echo_code = f'''
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = b"{PAYLOAD}"
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); body = self.rfile.read(n)
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
HTTPServer(("127.0.0.1", {target_port}), H).serve_forever()
'''
    echo = subprocess.Popen([sys.executable, "-c", echo_code])
    results = []
    try:
        ours_cmd = lambda c: [OURS, "run", "-c", c]
        xray_cmd = lambda c: [XRAY, "run", "-c", c]
        for mode in ["packet-up", "stream-up", "stream-one", "auto"]:
            vers = [("h1", ["http/1.1"]), ("h2", None)] + ([("h3", ["h3"])] if udp_ok() else [])
            if not udp_ok():
                print("SKIP h3 cases: UDP loopback unavailable in this environment", flush=True)
            for ver, alpn in vers:
                if mode == "auto" and ver == "h1":
                    pass  # auto+tls+h1 alpn -> packet-up H1
                port, socks = free_port(), free_port()
                o_tls_c = {"enabled": True, "server_name": "localhost", "insecure": True}
                o_tls_s = {"enabled": True, "server_name": "localhost",
                           "certificate": cert, "key": key}
                if alpn: o_tls_c["alpn"] = alpn; o_tls_s["alpn"] = alpn
                x_tls_c = {"serverName": "localhost", "pinnedPeerCertSha256": PCS}
                x_tls_s = {"certificates": [{"certificateFile": f"{d}/cert.pem",
                                             "keyFile": f"{d}/key.pem"}]}
                if alpn: x_tls_c["alpn"] = alpn; x_tls_s["alpn"] = alpn
                o_tr = {"type": "xhttp", "path": "/xh", "mode": mode, "host": "localhost"}
                x_tr = {"path": "/xh", "mode": mode, "host": "localhost"}
                r = run_case(f"ours2xray-{ver}-{mode}", xray_cmd,
                             xray_server(port, x_tr, "tls", x_tls_s),
                             ours_cmd, ours_client(socks, port, o_tr, o_tls_c),
                             target_port, d)
                if r is not None: results.append(r)
                port, socks = free_port(), free_port()
                r = run_case(f"xray2ours-{ver}-{mode}", ours_cmd,
                             ours_server(port, o_tr, o_tls_s),
                             xray_cmd, xray_client(socks, port, x_tr, "tls", x_tls_c),
                             target_port, d)
                if r is not None: results.append(r)
        # REALITY H2, modes auto/stream-one/stream-up/packet-up
        priv, pub = xray_reality_keys()
        print(f"reality keys generated: priv={'ok' if priv else 'MISSING'} pub={'ok' if pub else 'MISSING'}")
        if priv and pub:
            for mode in ["auto", "stream-one", "stream-up", "packet-up"]:
                port, socks = free_port(), free_port()
                o_tls_c = {"enabled": True, "server_name": "localhost",
                           "reality": {"enabled": True, "public_key": pub, "short_id": "abcd"}}
                o_tls_s = {"enabled": True, "server_name": "localhost",
                           "reality": {"enabled": True, "private_key": priv,
                                       "short_id": ["abcd"],
                                       "handshake": {"server": "127.0.0.1", "server_port": target_port}}}
                x_tls_c = {"serverName": "localhost", "publicKey": pub,
                           "shortId": "abcd", "fingerprint": "chrome"}
                x_tls_s = {"dest": f"127.0.0.1:{target_port}", "serverNames": ["localhost"],
                           "privateKey": priv, "shortIds": ["abcd"]}
                o_tr = {"type": "xhttp", "path": "/xh", "mode": mode, "host": "localhost"}
                x_tr = {"path": "/xh", "mode": mode, "host": "localhost"}
                r = run_case(f"ours2xray-reality-{mode}", xray_cmd,
                             xray_server(port, x_tr, "reality", None, x_tls_s),
                             ours_cmd, ours_client(socks, port, o_tr, o_tls_c),
                             target_port, d)
                if r is not None: results.append(r)
                port, socks = free_port(), free_port()
                r = run_case(f"xray2ours-reality-{mode}", ours_cmd,
                             ours_server(port, o_tr, o_tls_s),
                             xray_cmd, xray_client(socks, port, x_tr, "reality", None, x_tls_c),
                             target_port, d)
                if r is not None: results.append(r)
        # extra params case (packet-up H2 both directions)
        port, socks = free_port(), free_port()
        extra = {"xPaddingBytes": "200-300", "scMaxEachPostBytes": 65536,
                 "scMinPostsIntervalMs": 5, "scMaxBufferedPosts": 10,
                 "xmux": {"maxConcurrency": 4, "hKeepAlivePeriod": 30}}
        o_tls_c = {"enabled": True, "server_name": "localhost", "insecure": True}
        o_tls_s = {"enabled": True, "server_name": "localhost", "certificate": cert, "key": key}
        x_tls_c = {"serverName": "localhost", "pinnedPeerCertSha256": PCS}
        x_tls_s = {"certificates": [{"certificateFile": f"{d}/cert.pem", "keyFile": f"{d}/key.pem"}]}
        o_tr = {"type": "xhttp", "path": "/xh", "mode": "packet-up", "host": "localhost", "extra": extra}
        x_tr = {"path": "/xh", "mode": "packet-up", "host": "localhost", "extra": extra}
        r = run_case("ours2xray-h2-extra", xray_cmd, xray_server(port, x_tr, "tls", x_tls_s),
                     ours_cmd, ours_client(socks, port, o_tr, o_tls_c), target_port, d)
        if r is not None: results.append(r)
        port, socks = free_port(), free_port()
        r = run_case("xray2ours-h2-extra", ours_cmd, ours_server(port, o_tr, o_tls_s),
                     xray_cmd, xray_client(socks, port, x_tr, "tls", x_tls_c), target_port, d)
        if r is not None: results.append(r)
    finally:
        echo.terminate()
    print(f"RESULT {sum(results)}/{len(results)} passed; workdir {d}")
    sys.exit(0 if results and all(results) else 1)

if __name__ == "__main__":
    main()

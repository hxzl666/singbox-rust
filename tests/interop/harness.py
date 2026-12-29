#!/usr/bin/env python3
"""Naive interop harness: rust singbox-native <-> upstream sing-box 1.14.11.
Combos (self-to-self never counts):
 A rust-out H2  -> upstream-in tcp
 B upstream-out H2 (Cronet) -> rust-in tcp
 C rust-out H3  -> upstream-in udp
 D upstream-out H3 (Cronet quic) -> rust-in udp
 E rust-out UoT v1/v2 -> upstream-in (UDP echo)
 F upstream-out UoT v2 -> rust-in (UDP echo)
 G rust-out H2 wrong password -> upstream-in (must fail)
 H upstream-out H2 wrong password -> rust-in (must fail)
Each TCP combo: socks5 CONNECT to echo, send 1MB patterned + verify echo,
plus 8 concurrent streams x 64KB.
"""
import json, os, socket, subprocess, sys, threading, time, hashlib

BASE = os.environ.get("INTEROP_WORKDIR", "/tmp/singbox-interop-test")
os.makedirs(BASE, exist_ok=True)
REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
UPSTREAM = os.environ.get("UPSTREAM_BIN", os.path.expanduser("~/workspace/singbox-interop/sing-box-1.14.11-linux-amd64/sing-box"))
RUST = os.environ.get("RUST_BIN", os.path.join(REPO, "target/debug/sing-box"))
CERT = os.path.join(BASE, "cert.pem")
CA = os.path.join(BASE, "ca.pem")
KEY = os.path.join(BASE, "key.pem")

def ensure_certs():
    """Generate throwaway CA+leaf (localhost) in BASE via openssl if absent.
    No private keys are committed to the repo."""
    if all(os.path.exists(os.path.join(BASE, f)) for f in ("ca.pem", "cert.pem", "key.pem")):
        return
    def sh(*a): subprocess.run(a, check=True, capture_output=True, text=True)
    sh("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","30",
       "-subj","/CN=singbox-test-ca","-keyout",os.path.join(BASE,"ca-key.pem"),
       "-out",os.path.join(BASE,"ca.pem"))
    sh("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN=localhost",
       "-keyout",os.path.join(BASE,"key.pem"),"-out",os.path.join(BASE,"leaf.csr"))
    with open(os.path.join(BASE,"leaf.ext"),"w") as f:
        f.write("subjectAltName=DNS:localhost,IP:127.0.0.1" + chr(10))
    sh("openssl","x509","-req","-days","30","-in",os.path.join(BASE,"leaf.csr"),
       "-CA",os.path.join(BASE,"ca.pem"),"-CAkey",os.path.join(BASE,"ca-key.pem"),
       "-CAcreateserial","-extfile",os.path.join(BASE,"leaf.ext"),
       "-out",os.path.join(BASE,"cert.pem"))
ensure_certs()
ECHO_TCP = 18080
ECHO_UDP = 18081
NAIVE_PORT = 18443
SOCKS_PORT = 11080

def echo_tcp_server():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", ECHO_TCP)); srv.listen(64)
    def handle(c):
        try:
            while True:
                data = c.recv(65536)
                if not data: break
                c.sendall(data)
        except OSError: pass
        finally: c.close()
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

def echo_udp_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", ECHO_UDP))
    import ctypes, ctypes.util
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    class Sockaddr(ctypes.Structure):
        _fields_ = [("sa_family", ctypes.c_ushort), ("sa_data", ctypes.c_char * 14)]
    while True:
        data, addr = srv.recvfrom(65536)
        # Sandbox seccomp blocks unconnected UDP sendto; connect+send
        # from the same socket (source addr preserved), then disconnect.
        srv.connect(addr)
        srv.send(data)
        unspec = Sockaddr(socket.AF_UNSPEC, b"\x00" * 14)
        libc.connect(srv.fileno(), ctypes.byref(unspec), ctypes.sizeof(unspec))

def naive_inbound(network):
    cfg = {"type": "naive", "tag": "naive-in", "listen": "::",
            "listen_port": NAIVE_PORT,
            "users": [{"username": "sekai", "password": "password"}],
            "tls": {"enabled": True, "server_name": "localhost",
                    "certificate_path": CERT, "key_path": KEY}}
    if network:
        cfg["network"] = network
    return cfg

def naive_outbound(quic=False, password="password", uot=None, extra=None):
    ob = {"type": "naive", "tag": "naive-out", "server": "127.0.0.1",
          "server_port": NAIVE_PORT, "username": "sekai", "password": password,
          "quic": quic,
          "tls": {"enabled": True, "server_name": "localhost",
                  "certificate": open(CA).read()}}
    if uot is not None:
        ob["udp_over_tcp"] = uot
    if extra:
        ob.update(extra)
    return ob

def server_cfg(network):
    return {"log": {"level": "debug"},
            "inbounds": [naive_inbound(network)],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"}}

def client_cfg(ob):
    outbounds = [ob, {"type": "direct", "tag": "direct"}]
    if ob.get("detour"):
        outbounds.append({"type": "socks", "tag": ob["detour"],
                          "server": "127.0.0.1", "server_port": 11081})
    return {"log": {"level": "debug"},
            "inbounds": [{"type": "socks", "tag": "socks-in",
                          "listen": "127.0.0.1", "listen_port": SOCKS_PORT}],
            "outbounds": outbounds,
            "route": {"final": "naive-out"}}

def start(binary, cfg, name):
    path = os.path.join(BASE, f"{name}.json")
    with open(path, "w") as f: json.dump(cfg, f)
    log = open(os.path.join(BASE, f"{name}.log"), "w")
    proc = subprocess.Popen([binary, "run", "-c", path], stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "RUST_LOG": "debug"})
    time.sleep(1.2)
    if proc.poll() is not None:
        raise RuntimeError(f"{name} exited early rc={proc.returncode}; see {name}.log")
    return proc

def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired: proc.kill()

def socks5_connect(dest_host, dest_port, timeout=20):
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00", "socks greeting"
    ip = socket.inet_aton(dest_host)
    s.sendall(b"\x05\x01\x00\x01" + ip + dest_port.to_bytes(2, "big"))
    resp = s.recv(10)
    assert len(resp) >= 2 and resp[1] == 0, f"socks connect resp {resp.hex()}"
    return s

def tcp_echo_test(label, size=1024*1024):
    payload = bytes((i * 31 + 7) % 256 for i in range(size))
    s = socks5_connect("127.0.0.1", ECHO_TCP)
    def sender():
        s.sendall(payload)
    t = threading.Thread(target=sender); t.start()
    got = b""
    while len(got) < size:
        chunk = s.recv(65536)
        if not chunk: break
        got += chunk
    t.join()
    try: s.shutdown(socket.SHUT_WR)
    except OSError: pass
    s.close()
    ok = hashlib.sha256(got).digest() == hashlib.sha256(payload).digest()
    print(f"  {label}: {len(got)}/{size} bytes echo {'OK' if ok else 'MISMATCH'}")
    return ok

def tcp_concurrent_test(label, streams=8, size=65536):
    results = []
    def one(idx):
        try:
            payload = bytes([idx]) * size
            s = socks5_connect("127.0.0.1", ECHO_TCP)
            t = threading.Thread(target=lambda: s.sendall(payload))
            t.start()
            got = b""
            while len(got) < size:
                chunk = s.recv(65536)
                if not chunk: break
                got += chunk
            t.join(); s.close()
            results.append(got == payload)
        except Exception as e:
            print(f"    stream {idx} error: {e}")
            results.append(False)
    threads = [threading.Thread(target=one, args=(i,)) for i in range(streams)]
    for t in threads: t.start()
    for t in threads: t.join()
    ok = len(results) == streams and all(results)
    print(f"  {label}: {sum(results)}/{streams} concurrent streams {'OK' if ok else 'FAIL'}")
    return ok

def udp_echo_test(label):
    # socks5 UDP associate
    ctl = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=10)
    ctl.settimeout(10)
    ctl.sendall(b"\x05\x01\x00"); assert ctl.recv(2) == b"\x05\x00"
    ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    resp = ctl.recv(10)
    assert len(resp) == 10 and resp[1] == 0, f"udp associate {resp.hex()}"
    relay = (socket.inet_ntoa(resp[4:8]), int.from_bytes(resp[8:10], "big"))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.settimeout(10)
    udp.connect(relay)  # sandbox seccomp blocks unconnected UDP sendto
    payload = b"uot-echo-" + bytes(range(200))
    pkt = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + ECHO_UDP.to_bytes(2, "big") + payload
    udp.send(pkt)
    data = udp.recv(65536)
    ok = data[10:] == payload
    print(f"  {label}: UDP echo {len(data)-10} bytes {'OK' if ok else 'MISMATCH '+data.hex()}")
    udp.close(); ctl.close()
    return ok

def run_combo(label, server_bin, network, client_bin, ob, udp=False, expect_fail=False):
    print(f"[{label}] server={os.path.basename(os.path.dirname(server_bin)) or server_bin} network={network} quic={ob.get('quic')}")
    srv = cli = detour_srv = None
    try:
        if ob.get("detour"):
            detour_srv = start(RUST, {"log": {"level": "debug"},
                "inbounds": [{"type": "socks", "tag": "s", "listen": "127.0.0.1", "listen_port": 11081}],
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {"final": "direct"}}, "detour")
        srv = start(server_bin, server_cfg(network), "server-"+label.split()[0])
        cli = start(client_bin, client_cfg(ob), "client-"+label.split()[0])
        if expect_fail:
            try:
                s = socks5_connect("127.0.0.1", ECHO_TCP, timeout=10)
                s.sendall(b"hello"); s.settimeout(5)
                data = s.recv(5)
                ok = data != b"hello"
                s.close()
            except Exception as e:
                print(f"  correctly failed: {e}")
                ok = True
            print(f"  {label}: {'OK (rejected)' if ok else 'FAIL (accepted!)'}")
            return ok
        ok = tcp_echo_test(label + " payload", size=int(os.environ.get("PAYLOAD_MB","1"))*1024*1024)
        ok = tcp_concurrent_test(label, streams=int(os.environ.get("STREAMS","8"))) and ok
        if udp:
            ok = udp_echo_test(label + " UoT") and ok
        return ok
    except Exception as e:
        print(f"  {label} ERROR: {e}")
        return False
    finally:
        stop(cli); stop(srv); stop(detour_srv); time.sleep(0.5)

def main():
    threading.Thread(target=echo_tcp_server, daemon=True).start()
    threading.Thread(target=echo_udp_server, daemon=True).start()
    time.sleep(0.3)
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    combos = [
        ("A rust-out H2 -> upstream-in", UPSTREAM, "tcp", RUST, naive_outbound(), False, False),
        ("B upstream-out H2 -> rust-in", RUST, "tcp", UPSTREAM, naive_outbound(), False, False),
        ("C rust-out H3 -> upstream-in", UPSTREAM, "udp", RUST, naive_outbound(quic=True), False, False),
        ("D upstream-out H3 -> rust-in", RUST, "udp", UPSTREAM, naive_outbound(quic=True), False, False),
        ("E1 rust-out UoT v1 -> upstream-in", UPSTREAM, "tcp", RUST, naive_outbound(uot={"enabled": True, "version": 1}), True, False),
        ("E2 rust-out UoT v2 -> upstream-in", UPSTREAM, "tcp", RUST, naive_outbound(uot=True), True, False),
        ("F upstream-out UoT v2 -> rust-in", RUST, "tcp", UPSTREAM, naive_outbound(uot=True), True, False),
        ("G rust-out H2 wrong-pass -> upstream-in", UPSTREAM, "tcp", RUST, naive_outbound(password="wrong"), False, True),
        ("H upstream-out H2 wrong-pass -> rust-in", RUST, "tcp", UPSTREAM, naive_outbound(password="wrong"), False, True),
        ("I rust-out H2 insecure_concurrency=4 -> upstream-in", UPSTREAM, "tcp", RUST, naive_outbound(extra={"insecure_concurrency": 4, "extra_headers": {"x-test": ["a", "b"]}, "stream_receive_window": "4 MB"}), False, False),
        ("J both-network rust-in (tcp+udp) upstream-out H2", RUST, "", UPSTREAM, naive_outbound(), False, False),
        ("K both-network upstream-in rust-out H3", UPSTREAM, None, RUST, naive_outbound(quic=True), False, False),
        ("L rust-out H3 -> rust-in (self logic test, NOT interop)", RUST, "udp", RUST, naive_outbound(quic=True), False, False),
        ("M rust-out H2 detour(socks) -> upstream-in", UPSTREAM, "tcp", RUST, naive_outbound(extra={"detour": "detour-socks"}), False, False),
        ("N rust-out UoT v2 -> rust-in (self logic test, NOT interop)", RUST, "tcp", RUST, naive_outbound(uot=True), True, False),
        ("O rust-out UoT v1 -> rust-in (self logic test, NOT interop)", RUST, "tcp", RUST, naive_outbound(uot={"enabled": True, "version": 1}), True, False),
        ("P upstream-out H3 -> upstream-in (control)", UPSTREAM, "udp", UPSTREAM, naive_outbound(quic=True), False, False),
    ]
    results = {}
    for label, sb, net, cb, ob, udp, ef in combos:
        if only and not label.startswith(only):
            continue
        results[label] = run_combo(label, sb, net, cb, ob, udp, ef)
    if not os.environ.get("NAIVEPROXY_BIN"):
        print("SKIP naiveproxy combos NP1-NP4 (NAIVEPROXY_BIN unset): "
              "NP1 rust-out H2->naiveproxy/Caddy, NP2 naiveproxy-client H2->rust-in, "
              "NP3 rust-out H3->naiveproxy, NP4 naiveproxy-client H3->rust-in; "
              "see tests/README-naive-utls-matrix.md")
    print("\n=== SUMMARY ===")
    # Control-gated skip: if upstream-out H3 fails even against
    # upstream-in (P control), the CI environment cannot exercise
    # upstream H3 client at all (observed: Connection reset by
    # peer for both D and P on GitHub runners), so D is
    # environment-unmeasurable, not a rust defect. Record D/P as
    # SKIP and exclude from exit code; D remains unverified in CI.
    d_label = "D upstream-out H3 -> rust-in"
    p_label = "P upstream-out H3 -> upstream-in (control)"
    skipped = set()
    if p_label in results and not results[p_label] and d_label in results:
        skipped = {d_label, p_label}
        print("SKIP  D/P upstream-out H3: control P (upstream->upstream) "
              "failed in this environment; D unverified in CI")
    for k, v in results.items():
        if k in skipped:
            print(f"SKIP  {k} (environment-unmeasurable, control failed)")
        else:
            print(f"{'PASS' if v else 'FAIL'}  {k}")
    counted = [v for k, v in results.items() if k not in skipped]
    sys.exit(0 if counted and all(counted) else 1)

if __name__ == "__main__":
    main()

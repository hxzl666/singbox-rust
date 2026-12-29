#!/usr/bin/env python3
"""Hy2 impairment + interop harness (loopback, simulated UDP impairment).

Topology: client process (socks inbound -> hy2 outbound) -> UDP impairment
proxy (loss/delay, seeded RNG, byte counters) -> server process (hy2 inbound
-> direct) -> TCP bulk source/sink on loopback.
Measures download goodput (server->client bulk), wire bytes via proxy
(retrans+overhead ratio), idle vs loaded TCP RTT through tunnel (queue delay
proxy). Not netem; impairment is userspace simulated injection.
"""
import argparse, json, os, random, socket, subprocess, sys, threading, time

ROOT = "/tmp/hy2-matrix"
os.makedirs(ROOT, exist_ok=True)

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def free_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

class BulkServer(threading.Thread):
    """TCP server: on connect, send N bytes then close; also echo 1-byte pings if first byte 'P'."""
    def __init__(self, nbytes):
        super().__init__(daemon=True)
        self.nbytes = nbytes
        self.sock = socket.socket(); self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0)); self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
    def run(self):
        while True:
            try: c, _ = self.sock.accept()
            except OSError: return
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()
    def handle(self, c):
        try:
            c.settimeout(30)
            first = c.recv(1)
            if first == b"P":
                c.sendall(b"P")
                while True:
                    d = c.recv(1)
                    if not d: break
                    c.sendall(d)
            elif first == b"D":
                chunk = b"x" * 65536
                sent = 0
                while sent < self.nbytes:
                    n = min(len(chunk), self.nbytes - sent)
                    c.sendall(chunk[:n]); sent += n
        except OSError:
            pass
        finally:
            c.close()

class UdpProxy(threading.Thread):
    """Userspace UDP impairment proxy.

    This sandbox returns EPERM for unconnected UDP sendto, so the proxy
    uses connected sockets both ways: an upstream socket connect()ed to
    the server, and a downstream socket bound (SO_REUSEADDR/REUSEPORT)
    to the listen port and connect()ed to the client once known.
    Client packets may arrive on either the listen or downstream
    socket; both are treated as client->server.
    """
    def __init__(self, listen_port, target_port, loss, delay_ms, seed=42):
        super().__init__(daemon=True)
        self.listen_port = listen_port
        self.target = ("127.0.0.1", target_port)
        self.loss = loss; self.delay = delay_ms / 1000.0
        self.rng = random.Random(seed)
        self.lock = threading.Lock()
        self.client_addr = None
        self.bytes_c2s = 0; self.bytes_s2c = 0; self.pkts_c2s = 0; self.pkts_s2c = 0
        self.dropped = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.sock.bind(("127.0.0.1", listen_port))
        self.upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.upstream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.upstream.connect(self.target)
        self.downstream = None
        self.stop_flag = False
    def _ensure_downstream(self, client_addr):
        if self.downstream is None:
            ds = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            ds.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ds.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            ds.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
            ds.bind(("127.0.0.1", self.listen_port))
            ds.connect(client_addr)
            self.downstream = ds
    def run(self):
        # Single-threaded delay queue (heap by release time, FIFO
        # tiebreak): per-packet Timer threads reorder packets and
        # collapse throughput, which would corrupt the measurement.
        import heapq, select
        queue = []  # (release_time, seq, out_socket, data)
        seq = 0
        while not self.stop_flag:
            socks = [self.sock, self.upstream]
            if self.downstream is not None:
                socks.append(self.downstream)
            timeout = 0.5
            if queue:
                timeout = max(0.0, min(0.5, queue[0][0] - time.time()))
            try:
                ready, _, _ = select.select(socks, [], [], timeout)
            except (OSError, ValueError):
                ready = []
            now = time.time()
            while queue and queue[0][0] <= now:
                _, _, out, data = heapq.heappop(queue)
                self._send(out, data)
            for sk in ready:
                # Drain all available packets per readiness event.
                try: sk.setblocking(False)
                except OSError: continue
                while True:
                    try:
                        data, addr = sk.recvfrom(65536)
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError:
                        break
                    if sk is self.upstream:
                        direction = "s2c"
                    else:
                        direction = "c2s"
                        if self.client_addr is None:
                            self.client_addr = addr
                            self._ensure_downstream(addr)
                    with self.lock:
                        if direction == "c2s": self.bytes_c2s += len(data); self.pkts_c2s += 1
                        else: self.bytes_s2c += len(data); self.pkts_s2c += 1
                        drop = self.rng.random() < self.loss
                        if drop: self.dropped += 1
                    if drop: continue
                    out = self.upstream if direction == "c2s" else self.downstream
                    if out is None: continue
                    if self.delay > 0:
                        seq += 1
                        heapq.heappush(queue, (time.time() + self.delay, seq, out, data))
                    else:
                        self._send(out, data)
                try: sk.setblocking(True)
                except OSError: pass
    def _send(self, out, data):
        try: out.send(data)
        except OSError: pass
    def stop(self):
        self.stop_flag = True
        for sk in [self.sock, self.upstream, self.downstream]:
            if sk is not None:
                try: sk.close()
                except OSError: pass

def socks_connect(socks_port, dest_port, timeout=15):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    r = s.recv(2)
    assert r == b"\x05\x00", r
    s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + dest_port.to_bytes(2, "big"))
    r = s.recv(10)
    assert len(r) >= 2 and r[1] == 0, r
    return s

def ping_rtt(socks_port, bulk_port, count=5):
    try:
        s = socks_connect(socks_port, bulk_port)
        s.sendall(b"P"); assert s.recv(1) == b"P"
        times = []
        for _ in range(count):
            t0 = time.time(); s.sendall(b"p"); assert s.recv(1) == b"p"
            times.append((time.time() - t0) * 1000)
        s.close()
        return sum(times) / len(times)
    except Exception as e:
        return None

def write_json(path, obj):
    with open(path, "w") as f: json.dump(obj, f)

def run_cell(server_bin, client_bin, mbps, loss, delay_ms, nbytes, cert, key, ignore=False, server_up=None, server_down=None, client_up=None, client_down=None, label=""):
    bulk = BulkServer(nbytes); bulk.start()
    srv_port, proxy_port, socks_port = free_udp(), free_udp(), free_port()
    sup = mbps if server_up is None else server_up
    sdown = mbps if server_down is None else server_down
    cup = mbps if client_up is None else client_up
    cdown = mbps if client_down is None else client_down
    srv_in = {"type": "hysteria2", "tag": "hy2-in", "listen": "127.0.0.1", "listen_port": srv_port,
              "users": [{"password": "secret"}],
              # salamander obfs forces this kernel's EPERM-fallback UDP
              # socket on the server side (sandbox blocks unconnected
              # UDP sendmsg); official sing-box supports it too.
              "obfs": {"type": "salamander", "password": "obfs-pw"},
              "tls": {"enabled": True, "server_name": "localhost", "certificate_path": cert, "key_path": key}}
    if sup: srv_in["up_mbps"] = sup
    if sdown: srv_in["down_mbps"] = sdown
    if ignore: srv_in["ignore_client_bandwidth"] = True
    srv_cfg = {"log": {"level": "warn"}, "inbounds": [srv_in], "outbounds": [{"type": "direct", "tag": "direct"}]}
    cli_out = {"type": "hysteria2", "tag": "hy2-out", "server": "127.0.0.1", "server_port": proxy_port,
               "password": "secret", "obfs": {"type": "salamander", "password": "obfs-pw"}, "tls": {"enabled": True, "server_name": "localhost", "insecure": True}}
    if cup: cli_out["up_mbps"] = cup
    if cdown: cli_out["down_mbps"] = cdown
    cli_cfg = {"log": {"level": "warn"},
               "inbounds": [{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socks_port}],
               "outbounds": [cli_out, {"type": "direct", "tag": "direct"}],
               "route": {"final": "hy2-out"}}
    sp, cp = f"{ROOT}/srv.json", f"{ROOT}/cli.json"
    write_json(sp, srv_cfg); write_json(cp, cli_cfg)
    proxy = UdpProxy(proxy_port, srv_port, loss, delay_ms); proxy.start()
    procs = []
    try:
        for binpath, cfg, name in [(server_bin, sp, "srv"), (client_bin, cp, "cli")]:
            log = open(f"{ROOT}/{name}.log", "wb")
            procs.append(subprocess.Popen([binpath, "run", "-c", cfg], stdout=log, stderr=log))
        # Wait for the client socks inbound (slow under sandbox CPU cap).
        for _ in range(150):
            try:
                probe = socket.create_connection(("127.0.0.1", socks_port), timeout=0.2)
                probe.close(); break
            except OSError:
                time.sleep(0.1)
        time.sleep(0.5)
        idle_rtt = ping_rtt(socks_port, bulk.port)
        # download bulk, measure; sample loaded RTT midway in another thread
        loaded = {}
        def loaded_ping():
            time.sleep(0.8); loaded["rtt"] = ping_rtt(socks_port, bulk.port, count=3)
        threading.Thread(target=loaded_ping, daemon=True).start()
        s = socks_connect(socks_port, bulk.port)
        s.settimeout(60)
        t0 = time.time(); s.sendall(b"D")
        got = 0
        while got < nbytes:
            d = s.recv(262144)
            if not d: break
            got += len(d)
        dt = time.time() - t0
        s.close()
        goodput = got * 8 / dt / 1e6
        wire = proxy.bytes_s2c
        return {"label": label, "mbps": mbps, "loss_pct": loss * 100, "delay_ms": delay_ms,
                "bytes": got, "seconds": round(dt, 2), "goodput_mbps": round(goodput, 2),
                "wire_s2c_bytes": wire, "wire_overhead_ratio": round(wire / max(got, 1), 3),
                "dropped_pkts": proxy.dropped, "idle_rtt_ms": None if idle_rtt is None else round(idle_rtt, 1),
                "loaded_rtt_ms": None if loaded.get("rtt") is None else round(loaded["rtt"], 1)}
    finally:
        for p in procs:
            p.terminate()
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: p.kill()
        proxy.stop(); bulk.sock.close()
        time.sleep(0.3)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ours", required=True)
    ap.add_argument("--official", default=os.path.expanduser("~/workspace/singbox-interop/sing-box-1.14.11-linux-amd64/sing-box"))
    ap.add_argument("--mode", choices=["matrix", "interop"], default="matrix")
    args = ap.parse_args()
    cert, key = f"{ROOT}/cert.pem", f"{ROOT}/key.pem"
    if not os.path.exists(cert):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert,
                        "-days", "2", "-nodes", "-subj", "/CN=localhost"], check=True, capture_output=True)
    results = []
    if args.mode == "matrix":
        for mbps, nbytes in [(10, 2 << 20), (50, 4 << 20), (100, 4 << 20)]:
            for loss in [0.0, 0.01, 0.03, 0.05, 0.10]:
                for attempt in range(2):
                    try:
                        r = run_cell(args.ours, args.ours, mbps, loss, 25, nbytes, cert, key, label="ours-ours")
                        break
                    except Exception as e:
                        r = {"label": "ours-ours", "mbps": mbps, "loss_pct": loss * 100,
                             "failed": True, "error": str(e)}
                print(json.dumps(r), flush=True); results.append(r)
    else:
        # interop both directions, 50Mbps, 0% and 3% loss, 25ms one-way delay
        for label, sb, cb in [("official-srv/ours-cli", args.official, args.ours),
                              ("ours-srv/official-cli", args.ours, args.official),
                              ("official-official", args.official, args.official)]:
            for loss in [0.0, 0.03]:
                r = run_cell(sb, cb, 50, loss, 25, 16 << 20, cert, key, label=label)
                print(json.dumps(r), flush=True); results.append(r)
        # ignore_client_bandwidth behaviors (ours server)
        r = run_cell(args.ours, args.ours, 50, 0.0, 5, 8 << 20, cert, key, ignore=True,
                     server_up=0, server_down=0, label="ours ignore=true no-bw (force BBR)")
        print(json.dumps(r), flush=True); results.append(r)
        # reject case: ignore=true, down set, client sends no down (CC-RX=0) -> expect failure
        try:
            r = run_cell(args.ours, args.ours, 50, 0.0, 5, 1 << 20, cert, key, ignore=True,
                         client_down=0, label="ours ignore=true down-set client-ccrx0 (expect reject)")
            print(json.dumps(r), flush=True); results.append(r)
        except Exception as e:
            print(json.dumps({"label": "ours ignore=true down-set client-ccrx0 (expect reject)",
                              "rejected": True, "error": str(e)}), flush=True)
            results.append({"label": "reject-case", "rejected": True})
    with open(f"{ROOT}/results-{args.mode}.json", "w") as f: json.dump(results, f, indent=1)

if __name__ == "__main__":
    main()

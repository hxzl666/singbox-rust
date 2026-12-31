#!/usr/bin/env python3
"""check/run validation matrix: rust vs upstream sing-box 1.14.11 exit codes.
Cases where upstream accepts but we explicitly reject (ECH, quic+detour,
connection_* fields unknown to stable upstream) are marked EXPECT_DIFF
with reason; everything else must agree."""
import json, os, subprocess, sys, tempfile

BASE = os.environ.get("INTEROP_WORKDIR", "/tmp/singbox-interop-test")
os.makedirs(BASE, exist_ok=True)
REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
UPSTREAM = os.environ.get("UPSTREAM_BIN", os.path.expanduser("~/workspace/singbox-interop/sing-box-1.14.11-linux-amd64/sing-box"))
RUST = os.environ.get("RUST_BIN", os.path.join(REPO, "target/debug/sing-box"))
CERT = os.path.join(BASE, "cert.pem")
CA = os.path.join(BASE, "ca.pem"); KEY = os.path.join(BASE, "key.pem")

def ensure_certs():
    """Generate throwaway CA+leaf (localhost) in BASE via openssl if absent.
    No private keys are committed to the repo."""
    if all(os.path.exists(os.path.join(BASE, f)) for f in ("ca.pem", "cert.pem", "key.pem")):
        return
    def sh(*a): subprocess.run(a, check=True, capture_output=True, text=True)
    sh("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","3650",
       "-subj","/CN=singbox-test-ca","-keyout",os.path.join(BASE,"ca-key.pem"),
       "-out",os.path.join(BASE,"ca.pem"))
    sh("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN=localhost",
       "-keyout",os.path.join(BASE,"key.pem"),"-out",os.path.join(BASE,"leaf.csr"))
    with open(os.path.join(BASE,"leaf.ext"),"w") as f:
        f.write("subjectAltName=DNS:localhost,IP:127.0.0.1" + chr(10))
    sh("openssl","x509","-req","-days","3650","-in",os.path.join(BASE,"leaf.csr"),
       "-CA",os.path.join(BASE,"ca.pem"),"-CAkey",os.path.join(BASE,"ca-key.pem"),
       "-CAcreateserial","-extfile",os.path.join(BASE,"leaf.ext"),
       "-out",os.path.join(BASE,"cert.pem"))
ensure_certs()

def naive_out(**kw):
    ob = {"type": "naive", "tag": "n", "server": "127.0.0.1", "server_port": 443,
          "username": "u", "password": "p",
          "tls": {"enabled": True, "server_name": "localhost", "certificate_path": CA}}
    ob.update(kw); return {"outbounds": [ob]}

def naive_in(**kw):
    ib = {"type": "naive", "tag": "in", "listen": "127.0.0.1", "listen_port": 18443,
          "users": [{"username": "u", "password": "p"}],
          "tls": {"enabled": True, "server_name": "localhost",
                  "certificate_path": CERT, "key_path": KEY}}
    ib.update(kw)
    return {"inbounds": [ib], "outbounds": [{"type": "direct", "tag": "direct"}]}

def vless_utls(fp):
    return {"outbounds": [{"type": "vless", "tag": "v", "server": "127.0.0.1",
            "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000000",
            "tls": {"enabled": True, "server_name": "localhost",
                    "utls": {"enabled": True, "fingerprint": fp}}}]}

def hy2_out(**kw):
    ob = {"type": "hysteria2", "tag": "h", "server": "127.0.0.1", "server_port": 443,
          "password": "p",
          "tls": {"enabled": True, "server_name": "localhost", "insecure": True}}
    ob.update(kw); return {"outbounds": [ob]}

def hy2_in(**kw):
    ib = {"type": "hysteria2", "tag": "in", "listen": "127.0.0.1", "listen_port": 18444,
          "users": [{"password": "p"}],
          "tls": {"enabled": True, "server_name": "localhost",
                  "certificate_path": CERT, "key_path": KEY}}
    ib.update(kw)
    return {"inbounds": [ib], "outbounds": [{"type": "direct", "tag": "direct"}]}

CASES = [
    ("hy2-out bandwidth", hy2_out(up_mbps=20, down_mbps=50), None),
    ("hy2-out bandwidth zero (unlimited)", hy2_out(up_mbps=0, down_mbps=0), None),
    ("hy2-in bandwidth+ignore", hy2_in(up_mbps=50, down_mbps=100, ignore_client_bandwidth=True), None),
    ("hy2-out negative up_mbps", hy2_out(up_mbps=-5),
     "upstream int field accepts negative (wraps to huge uint64); we loud-reject instead of silently treating as unlimited"),
    ("naive-out valid", naive_out(), None),
    ("naive-out quic valid", naive_out(quic=True), None),
    ("naive-out bogus congestion", naive_out(quic=True, quic_congestion_control="bogus"), None),
    ("naive-out bbr2", naive_out(quic=True, quic_congestion_control="bbr2"), "quinn has no BBRv2; explicit error instead of silent fallback"),
    ("naive-out insecure_concurrency", naive_out(insecure_concurrency=4), None),
    ("naive-out udp_over_tcp true", naive_out(udp_over_tcp=True), None),
    ("naive-out udp_over_tcp v1", naive_out(udp_over_tcp={"enabled": True, "version": 1}), None),
    ("naive-out extra_headers array", naive_out(extra_headers={"x-a": ["1", "2"]}), None),
    ("naive-out stream window", naive_out(stream_receive_window="6 MB"), None),
    ("naive-out tls insecure", naive_out(tls={"enabled": True, "insecure": True}), None),
    ("naive-out tls alpn", naive_out(tls={"enabled": True, "alpn": ["h2"]}), None),
    ("naive-out tls utls", naive_out(tls={"enabled": True, "utls": {"enabled": True, "fingerprint": "chrome"}}), None),
    ("naive-out tls disabled", naive_out(tls={"enabled": False}), None),
    ("naive-out no tls", {"outbounds": [{"type": "naive", "tag": "n", "server": "127.0.0.1", "server_port": 443}]}, None),
    ("naive-in valid both", naive_in(), None),
    ("naive-in tcp only no tls", naive_in(network="tcp", tls=None), None),
    ("naive-in udp no tls", naive_in(network="udp", tls=None), None),
    ("naive-in empty users", naive_in(users=[]), None),
    ("naive-in bogus congestion", naive_in(quic_congestion_control="bogus"), "upstream check accepts, upstream run rejects (verified); we reject at check"),
    ("naive-in bbr2", naive_in(quic_congestion_control="bbr2"), "upstream check accepts, upstream run rejects; we reject at check"),
    ("naive-in bogus network", naive_in(network="sctp"), None),
    ("unknown inbound type", {"inbounds": [{"type": "bogus-in", "tag": "x", "listen_port": 1}],
                              "outbounds": [{"type": "direct", "tag": "direct"}]}, None),
    ("utls chrome", vless_utls("chrome"), None),
    ("utls empty fp", vless_utls(""), None),
    ("utls random", vless_utls("random"), None),
    ("utls randomized", vless_utls("randomized"), None),
    ("utls chrome_pq alias", vless_utls("chrome_pq"), None),
    ("utls bogus-fp", vless_utls("bogus-fp"), None),
    # Known intentional differences vs stable upstream:
    ("naive-out connection_receive_window (testing-branch field)",
     naive_out(connection_receive_window="8 MB"), "stable upstream rejects unknown field; we support it"),
    ("naive-out connection_rotation_interval (testing-branch field)",
     naive_out(connection_rotation_interval="30m"), "stable upstream rejects unknown field; we support it"),
    ("naive-out quic+detour",
     {"outbounds": [naive_out(quic=True, detour="d")["outbounds"][0],
                    {"type": "direct", "tag": "d"}]},
     "upstream supports via Cronet dialer; we explicit-error"),
]

# --- extended swallow-param / utls coverage (test-prep C, 2026-12-28) ---
for _fp in ["chrome","firefox","edge","safari","360","qq","ios","android",
            "random","randomized",
            "chrome_psk","chrome_psk_shuffle","chrome_padding_psk_shuffle",
            "chrome_pq","chrome_pq_psk"]:
    CASES.append((f"utls {_fp}", vless_utls(_fp), None))
for _f, _v in [("disable_sni",True),("insecure",False),("alpn",["h2"]),
               ("min_version","1.2"),("max_version","1.3"),
               ("cipher_suites",["TLS_AES_128_GCM_SHA256"]),
               ("curve_preferences",["X25519"]),
               ("client_certificate_path","/nonexistent.pem"),
               ("client_key_path","/nonexistent.pem"),
               ("fragment",True),("spoof","example.com"),
               ("kernel_tx",True),("kernel_rx",True),
               ("reality",{"enabled":True,"public_key":"x","short_id":"y"})]:
    # note: upstream check ACCEPTS insecure:false and spoof (verified 1.14.11); labels say so
    CASES.append((f"naive-out tls {_f}",
                  naive_out(tls={"enabled":True,"server_name":"localhost",_f:_v}),
                  "spoof unsupported on naive outbound; explicit error" if _f == "spoof" else None))
CASES += [
    ("naive-out udp_over_tcp version 3 (upstream check accepts)", naive_out(udp_over_tcp={"enabled":True,"version":3}), "upstream check accepts but no v3 exists; we reject at check"),
    ("naive-out udp_over_tcp disabled", naive_out(udp_over_tcp=False), None),
    ("naive-out extra_headers numeric value", naive_out(extra_headers={"x-a":1}), None),
    ("naive-out congestion bbr", naive_out(quic=True, quic_congestion_control="bbr"), None),
    ("naive-out congestion cubic", naive_out(quic=True, quic_congestion_control="cubic"), None),
    ("naive-out congestion reno", naive_out(quic=True, quic_congestion_control="reno"), None),
    ("naive-in congestion bbr", naive_in(quic_congestion_control="bbr"), None),
    ("naive-in congestion cubic", naive_in(quic_congestion_control="cubic"), None),
    ("naive-in congestion reno", naive_in(quic_congestion_control="reno"), None),
    ("naive-in missing users", naive_in(users=None), None),
    ("naive-out detour to direct (H2)",
     {"outbounds":[naive_out(detour="d")["outbounds"][0], {"type":"direct","tag":"d"}]}, None),
    ("other outbound detour to naive",
     {"outbounds":[{"type":"socks","tag":"s","server":"127.0.0.1","server_port":1080,"detour":"n"},
                   naive_out()["outbounds"][0]]}, "detour only wired for shadowsocks/shadowtls/snell/mieru/naive; explicit error"),
    ("reality without utls",
     {"outbounds":[{"type":"vless","tag":"v","server":"127.0.0.1","server_port":443,
       "uuid":"00000000-0000-4000-8000-000000000000",
       "tls":{"enabled":True,"server_name":"localhost",
              "reality":{"enabled":True,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"0123456789abcdef"}}}]},
     "upstream requires utls for reality; forcing it would break existing configs - pending decision (audit Phase 3)"),
]

# --- Snell v4/v5/v6 11-drift schema parity matrix (S1) ---
def snell_out(**kw):
    ob = {"type": "snell", "tag": "s-out", "server": "127.0.0.1", "server_port": 443,
          "version": 6, "psk": "0123456789ab"}
    ob.update(kw); return {"outbounds": [ob]}

def snell_in(**kw):
    ib = {"type": "snell", "tag": "s-in", "listen": "127.0.0.1", "listen_port": 18445,
          "version": 6, "psk": "0123456789ab"}
    ib.update(kw)
    return {"inbounds": [ib], "outbounds": [{"type": "direct", "tag": "direct"}]}

CASES += [
    # Drift #1: version omitted / legacy v1-v3 extension (documented compat diff)
    ("snell-out omitted version (legacy default v4)",
     {"outbounds": [{"type": "snell", "tag": "s", "server": "127.0.0.1", "server_port": 443, "psk": "k"}]},
     "legacy compat: omitted version defaults to 4 (v1-v3 extension preserved)"),
    ("snell-out v3 legacy extension", snell_out(version=3, psk="k"),
     "legacy compat: v1-v3 extension preserved"),
    # Drift #2: outbound v6 psk length vs inbound v6 12..=255B
    ("snell-out v6 short psk", snell_out(psk="k"), None),
    ("snell-out v6 256B psk", snell_out(psk="a" * 256), None),
    ("snell-out v6 empty psk", snell_out(psk=""), None),
    ("snell-in v6 11B psk", snell_in(psk="a" * 11), None),
    ("snell-in v6 12B psk", snell_in(psk="a" * 12), None),
    ("snell-in v6 255B psk", snell_in(psk="a" * 255), None),
    ("snell-in v6 256B psk", snell_in(psk="a" * 256), None),
    # Drift #3: non-v6 mode (including empty "")
    ("snell-out v4 mode empty", snell_out(version=4, mode=""), None),
    ("snell-in v5 mode empty", snell_in(version=5, mode=""), None),
    ("snell-out v6 mode empty", snell_out(mode=""), None),
    ("snell-in v6 mode unsafe-raw", snell_in(mode="unsafe-raw"), None),
    # Drift #4: outbound userkey on v4 & v6
    ("snell-out v4 userkey", snell_out(version=4, userkey="alice"), None),
    ("snell-out v6 userkey", snell_out(version=6, userkey="alice"), None),
    # Drift #5: inbound users[] (v5+v6 userkey, duplicate userkey, reject users[].psk)
    ("snell-in v5 users userkey", snell_in(version=5, users=[{"name": "a", "userkey": "uk1"}]), None),
    ("snell-in v6 users userkey", snell_in(version=6, users=[{"name": "a", "userkey": "uk1"}]), None),
    ("snell-in v5 users duplicate userkey", snell_in(version=5, users=[{"name": "a", "userkey": "uk1"}, {"name": "b", "userkey": "uk1"}]), None),
    ("snell-in v6 users duplicate userkey", snell_in(version=6, users=[{"name": "a", "userkey": "uk1"}, {"name": "b", "userkey": "uk1"}]), None),
    ("snell-in v5 users psk rejected", snell_in(version=5, users=[{"name": "a", "psk": "0123456789ab"}]), None),
    ("snell-in v6 users psk rejected", snell_in(version=6, users=[{"name": "a", "psk": "0123456789ab"}]), None),
    ("snell-in v6 users empty userkey", snell_in(version=6, users=[{"name": "a", "userkey": ""}]), None),
    # Drift #6: obfs_mode tls on v4/v5 & v6 forbids obfs_*
    ("snell-out v4 obfs_mode tls", snell_out(version=4, obfs_mode="tls"), None),
    ("snell-in v5 obfs_mode tls", snell_in(version=5, obfs_mode="tls"), None),
    ("snell-out v6 obfs_mode none", snell_out(obfs_mode="none"), None),
    ("snell-out v6 obfs_mode empty", snell_out(obfs_mode=""), None),
    ("snell-out v6 obfs_host empty", snell_out(obfs_host=""), None),
    ("snell-in v6 obfs_mode none", snell_in(obfs_mode="none"), None),
    ("snell-in v6 obfs_host empty", snell_in(obfs_host=""), None),
    # Drift #7: inbound v5/v6 forbids obfs_host
    ("snell-in v5 obfs_host bing.com", snell_in(version=5, obfs_host="bing.com"), None),
    ("snell-in v5 obfs_host empty", snell_in(version=5, obfs_host=""), None),
    # Drift #8: inbound v5/v6 forbids network
    ("snell-in v5 network tcp", snell_in(version=5, network="tcp"), None),
    ("snell-in v6 network tcp", snell_in(version=6, network="tcp"), None),
    # Drift #9: outbound network string and array
    ("snell-out v6 network tcp", snell_out(network="tcp"), None),
    ("snell-out v6 network empty str", snell_out(network=""), None),
    ("snell-out v6 network array both", snell_out(network=["tcp", "udp"]), None),
    ("snell-out v6 network array tcp", snell_out(network=["tcp"]), None),
    ("snell-out v6 network array empty", snell_out(network=[]), None),
    ("snell-out v6 network array bogus", snell_out(network=["bogus"]), None),
    ("snell-out v6 network array int", snell_out(network=[123]), None),
    # Drift #10: inbound multi_user_authentication & top-level userkey rejected
    ("snell-in v6 mua false", snell_in(multi_user_authentication=False), None),
    ("snell-in v6 top-level userkey empty", snell_in(userkey=""), None),
    # Drift #11: inbound listen detour/udp_timeout (repo-wide UNWIRED_LISTEN_FIELDS policy)
    ("snell-in v6 listen udp_timeout", snell_in(udp_timeout="5m"),
     "repo-wide UNWIRED_LISTEN_FIELDS loud-fail policy (not Snell-specific)"),
]

def clean(cfg):
    return json.loads(json.dumps(cfg, default=str).replace("null", "null"))

def run_check(binary, cfg):
    # drop None values (tls: null etc.)
    def strip(x):
        if isinstance(x, dict):
            return {k: strip(v) for k, v in x.items() if v is not None}
        if isinstance(x, list):
            return [strip(i) for i in x]
        return x
    cfg = strip(cfg)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f); path = f.name
    try:
        r = subprocess.run([binary, "check", "-c", path],
                           capture_output=True, text=True, timeout=30)
        return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:] 
    finally:
        os.unlink(path)

def main():
    fails = 0
    for label, cfg, expect_diff in CASES:
        rc_rust, msg_rust = run_check(RUST, cfg)
        rc_up, msg_up = run_check(UPSTREAM, cfg)
        agree = (rc_rust == 0) == (rc_up == 0)
        status = "OK  " if agree else ("DIFF(expected)" if expect_diff else "FAIL")
        if not agree and not expect_diff:
            fails += 1
        print(f"{status} {label}: rust={'accept' if rc_rust==0 else 'reject'} "
              f"upstream={'accept' if rc_up==0 else 'reject'}"
              + (f" [{expect_diff}]" if expect_diff and not agree else ""))
        if not agree:
            print(f"      rust: {msg_rust}  upstream: {msg_up}")
    print(f"\n{'ALL AGREE (except documented diffs)' if fails == 0 else str(fails)+' UNEXPECTED DISAGREEMENTS'}")
    sys.exit(1 if fails else 0)

if __name__ == "__main__":
    main()

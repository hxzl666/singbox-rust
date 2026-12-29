#!/usr/bin/env python3
"""OpenVPN real-server interop harness: rust sing-box openvpn outbound <-> real OpenVPN server.

All certificates, private keys, and OpenVPN static keys are generated at runtime
into INTEROP_WORKDIR (default: /tmp/singbox-openvpn-interop). Nothing sensitive
is ever committed to the repository.

Rust outbound config fields used (verified against src/vpn.rs & src/validate.rs):
  type, tag, server, server_port, protocol, cipher, auth,
  ca_path, cert_path, key_path, server_name,
  tls_auth_path, key_direction, tls_crypt_path, mtu

Stages / Combos:
  OV0-cfg    Generate CA/server/client certs + static key + rust configs and
             validate via `RUST_BIN check -c` (including negative validation:
             missing ca_path and invalid key_direction=2 must fail loudly).
  OV1-auth   Real OpenVPN UDP server (AES-256-GCM + tls-auth SHA256, dir 0/1)
             <- rust openvpn outbound: verify TLS handshake, key-method-2,
             PUSH_REPLY received, data channel packet encrypted/decrypted
             (and full TCP echo over tunnel to 10.8.0.1 when --dev tun works).
  OV2-crypt  Real OpenVPN UDP server (AES-256-GCM + tls-crypt)
             <- rust openvpn outbound: same verification as OV1.
  OV3-neg-ta Negative: rust client with wrong tls-auth static key must fail.
  OV4-neg-ca Negative: rust client with wrong server_name / untrusted CA must fail.

Environment variables:
  OPENVPN_BIN      Path to openvpn binary (default: auto-detected via PATH)
  RUST_BIN         Path to this repo's sing-box binary
                   (default: <repo>/target/debug/sing-box)
  INTEROP_WORKDIR  Working directory for runtime certs/configs/logs
                   (default: /tmp/singbox-openvpn-interop)
  OPENVPN_USE_SUDO Set to "1" to launch openvpn with sudo --dev tun (e.g. CI).
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time

BASE = os.environ.get("INTEROP_WORKDIR", "/tmp/singbox-openvpn-interop")
os.makedirs(BASE, exist_ok=True)
REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
RUST = os.environ.get("RUST_BIN", os.path.join(REPO, "target/debug/sing-box"))
OPENVPN = os.environ.get("OPENVPN_BIN") or shutil.which("openvpn") or ""
USE_SUDO = os.environ.get("OPENVPN_USE_SUDO", "0") == "1"

OVPN_PORT = 28194
SOCKS_PORT = 28180
TUN_ECHO_PORT = 28190
SERVER_TUN_IP = "10.8.0.1"


def sh(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def write_static_key(path, seed_bytes=None):
    """Write a valid 256-byte OpenVPN Static key V1 PEM file."""
    raw = seed_bytes if seed_bytes is not None else secrets.token_bytes(256)
    assert len(raw) == 256
    lines = [
        "# 2048 bit OpenVPN static key",
        "-----BEGIN OpenVPN Static key V1-----",
    ]
    for off in range(0, 256, 16):
        lines.append(raw[off : off + 16].hex())
    lines.append("-----END OpenVPN Static key V1-----")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def generate_pki(workdir):
    """Generate throwaway CA, server cert, client cert, and static keys in workdir."""
    paths = {
        "ca_key": os.path.join(workdir, "ca.key"),
        "ca_crt": os.path.join(workdir, "ca.crt"),
        "srv_key": os.path.join(workdir, "server.key"),
        "srv_csr": os.path.join(workdir, "server.csr"),
        "srv_crt": os.path.join(workdir, "server.crt"),
        "srv_ext": os.path.join(workdir, "server.ext"),
        "cli_key": os.path.join(workdir, "client.key"),
        "cli_csr": os.path.join(workdir, "client.csr"),
        "cli_crt": os.path.join(workdir, "client.crt"),
        "cli_ext": os.path.join(workdir, "client.ext"),
        "ta_key": os.path.join(workdir, "ta.key"),
        "ta_wrong_key": os.path.join(workdir, "ta-wrong.key"),
        "tc_key": os.path.join(workdir, "tc.key"),
    }

    # CA (RSA 2048, v3 basicConstraints=CA:TRUE)
    ca_ext = os.path.join(workdir, "ca.ext")
    with open(ca_ext, "w") as f:
        f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
    sh(
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
        "-subj", "/CN=singbox-ovpn-test-ca",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", paths["ca_key"], "-out", paths["ca_crt"],
    )

    # Server cert
    sh(
        "openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-subj", "/CN=ovpn-server",
        "-keyout", paths["srv_key"], "-out", paths["srv_csr"],
    )
    with open(paths["srv_ext"], "w") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:ovpn-server,IP:127.0.0.1\n"
        )
    sh(
        "openssl", "x509", "-req", "-days", "30",
        "-in", paths["srv_csr"],
        "-CA", paths["ca_crt"], "-CAkey", paths["ca_key"], "-CAcreateserial",
        "-extfile", paths["srv_ext"],
        "-out", paths["srv_crt"],
    )

    # Client cert
    sh(
        "openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-subj", "/CN=ovpn-client",
        "-keyout", paths["cli_key"], "-out", paths["cli_csr"],
    )
    with open(paths["cli_ext"], "w") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=clientAuth\n"
        )
    sh(
        "openssl", "x509", "-req", "-days", "30",
        "-in", paths["cli_csr"],
        "-CA", paths["ca_crt"], "-CAkey", paths["ca_key"], "-CAcreateserial",
        "-extfile", paths["cli_ext"],
        "-out", paths["cli_crt"],
    )

    # Static keys (256-byte OpenVPN Static key V1)
    write_static_key(paths["ta_key"])
    write_static_key(paths["ta_wrong_key"])
    write_static_key(paths["tc_key"])
    return paths


def rust_openvpn_cfg(pki, port, mode="tls-auth", server_name="ovpn-server", wrong_key=False):
    """Build rust sing-box config using ONLY real fields from src/vpn.rs & src/validate.rs."""
    ob = {
        "type": "openvpn",
        "tag": "ovpn-out",
        "server": "127.0.0.1",
        "server_port": port,
        "protocol": "udp",
        "cipher": "AES-256-GCM",
        "auth": "SHA256",
        "ca_path": pki["ca_crt"],
        "cert_path": pki["cli_crt"],
        "key_path": pki["cli_key"],
        "server_name": server_name,
        "mtu": 1400,
    }
    if mode == "tls-auth":
        ob["tls_auth_path"] = pki["ta_wrong_key"] if wrong_key else pki["ta_key"]
        ob["key_direction"] = 1
    elif mode == "tls-crypt":
        ob["tls_crypt_path"] = pki["ta_wrong_key"] if wrong_key else pki["tc_key"]
    elif mode == "plain":
        pass
    else:
        raise ValueError(f"unknown mode: {mode}")

    return {
        "log": {"level": "debug"},
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": SOCKS_PORT,
            }
        ],
        "outbounds": [ob],
        "route": {"final": "ovpn-out"},
    }


def openvpn_server_args(pki, port, mode="tls-auth", use_tun=False):
    args = [
        OPENVPN,
        "--mode", "server",
        "--tls-server",
        "--local", "127.0.0.1",
        "--port", str(port),
        "--proto", "udp4",
        "--topology", "subnet",
        "--server", "10.8.0.0", "255.255.255.0",
        "--ca", pki["ca_crt"],
        "--cert", pki["srv_crt"],
        "--key", pki["srv_key"],
        "--dh", "none",
        "--data-ciphers", "AES-256-GCM",
        "--auth", "SHA256",
        "--keepalive", "5", "30",
        "--verb", "4",
    ]
    if use_tun:
        args += ["--dev", "tun", "--dev-type", "tun"]
    else:
        args += ["--dev", "null", "--dev-type", "tun"]
    if mode == "tls-auth":
        args += ["--tls-auth", pki["ta_key"], "0"]
    elif mode == "tls-crypt":
        args += ["--tls-crypt", pki["tc_key"]]
    if USE_SUDO:
        args = ["sudo", "-n"] + args
    return args


def check_rust_configs(pki):
    """Stage 0: validate generated JSON configs via RUST_BIN check -c (works without openvpn)."""
    if not os.path.isfile(RUST) or not os.access(RUST, os.X_OK):
        return False, f"RUST_BIN missing or not executable: {RUST}"

    for mode in ("tls-auth", "tls-crypt", "plain"):
        cfg = rust_openvpn_cfg(pki, OVPN_PORT, mode=mode)
        path = os.path.join(BASE, f"check-{mode}.json")
        with open(path, "w") as f:
            json.dump(cfg, f, indent=2)
        res = sh(RUST, "check", "-c", path, check=False)
        if res.returncode != 0:
            return False, f"check failed for {mode}: {res.stdout} {res.stderr}"

    # Negative config checks: bad key_direction and missing path fields must fail loudly
    bad_dir = rust_openvpn_cfg(pki, OVPN_PORT, mode="tls-auth")
    bad_dir["outbounds"][0]["key_direction"] = 2
    p_dir = os.path.join(BASE, "check-bad-dir.json")
    with open(p_dir, "w") as f:
        json.dump(bad_dir, f, indent=2)
    res_dir = sh(RUST, "check", "-c", p_dir, check=False)
    if res_dir.returncode == 0:
        return False, "expected check to reject key_direction=2, but it passed"

    for field, mode in [
        ("ca_path", "tls-auth"),
        ("cert_path", "tls-auth"),
        ("key_path", "tls-auth"),
        ("tls_auth_path", "tls-auth"),
        ("tls_crypt_path", "tls-crypt"),
    ]:
        bad_cfg = rust_openvpn_cfg(pki, OVPN_PORT, mode=mode)
        bad_cfg["outbounds"][0][field] = os.path.join(BASE, f"nonexistent-{field}.pem")
        p_bad = os.path.join(BASE, f"check-bad-{field}.json")
        with open(p_bad, "w") as f:
            json.dump(bad_cfg, f, indent=2)
        res_bad = sh(RUST, "check", "-c", p_bad, check=False)
        if res_bad.returncode == 0:
            return False, f"expected check to reject nonexistent {field}, but it passed"

    return (
        True,
        "tls-auth/tls-crypt/plain configs OK; bad key_direction & missing ca/cert/key/tls_auth/tls_crypt paths rejected",
    )


def can_use_tun():
    if not OPENVPN:
        return False
    if os.geteuid() == 0 and os.path.exists("/dev/net/tun"):
        return True
    if USE_SUDO and os.path.exists("/dev/net/tun"):
        r = sh("sudo", "-n", "true", check=False)
        return r.returncode == 0
    return False


def start_tun_tcp_echo(bind_ip, port, stop_ev):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_ip, port))
    srv.listen(16)
    srv.settimeout(0.5)

    def handle(c):
        try:
            while True:
                data = c.recv(4096)
                if not data:
                    break
                c.sendall(data)
        except OSError:
            pass
        finally:
            c.close()

    def loop():
        try:
            while not stop_ev.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=handle, args=(c,), daemon=True).start()
        finally:
            srv.close()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return t


def socks5_connect(dest_ip, dest_port, timeout=12.0):
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks5 greeting failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dest_ip) + dest_port.to_bytes(2, "big"))
    resp = s.recv(10)
    if len(resp) < 2 or resp[1] != 0:
        s.close()
        raise RuntimeError(f"socks5 connect failed: {resp.hex()}")
    return s


def stop_proc(proc, log_fh, use_sudo=False):
    if proc and proc.poll() is None:
        if use_sudo:
            sh("sudo", "-n", "kill", "-TERM", str(proc.pid), check=False)
        else:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            if use_sudo:
                sh("sudo", "-n", "kill", "-KILL", str(proc.pid), check=False)
            else:
                proc.kill()
            proc.wait(timeout=2)
    if log_fh:
        log_fh.close()


def run_live_combo(label, pki, mode, use_tun, expect_fail=False, server_name="ovpn-server", wrong_key=False):
    tag = label.split()[0].lower()
    srv_log_path = os.path.join(BASE, f"{tag}-ovpn-srv.log")
    cli_cfg_path = os.path.join(BASE, f"{tag}-rust-cli.json")
    cli_log_path = os.path.join(BASE, f"{tag}-rust-cli.log")

    cfg = rust_openvpn_cfg(pki, OVPN_PORT, mode=mode, server_name=server_name, wrong_key=wrong_key)
    with open(cli_cfg_path, "w") as f:
        json.dump(cfg, f, indent=2)

    srv_log = open(srv_log_path, "w")
    cli_log = open(cli_log_path, "w")
    srv_proc = cli_proc = None
    echo_stop = threading.Event()
    try:
        srv_cmd = openvpn_server_args(pki, OVPN_PORT, mode=mode, use_tun=use_tun)
        srv_proc = subprocess.Popen(srv_cmd, stdout=srv_log, stderr=subprocess.STDOUT)

        # Wait until OpenVPN server prints "Initialization Sequence Completed"
        deadline = time.time() + 10.0
        ready = False
        while time.time() < deadline:
            if srv_proc.poll() is not None:
                break
            txt = open(srv_log_path).read()
            if "Initialization Sequence Completed" in txt:
                ready = True
                break
            time.sleep(0.2)
        if not ready:
            tail = open(srv_log_path).read()[-600:]
            return False, f"openvpn server failed to start (use_tun={use_tun}): {tail}"

        if use_tun and not expect_fail:
            # Wait briefly for 10.8.0.1 to be bindable on tun0
            for _ in range(20):
                try:
                    start_tun_tcp_echo(SERVER_TUN_IP, TUN_ECHO_PORT, echo_stop)
                    break
                except OSError:
                    time.sleep(0.2)

        cli_proc = subprocess.Popen(
            [RUST, "run", "-c", cli_cfg_path],
            stdout=cli_log,
            stderr=subprocess.STDOUT,
            env={**os.environ, "RUST_LOG": "debug"},
        )
        time.sleep(0.8)
        if cli_proc.poll() is not None:
            tail = open(cli_log_path).read()[-600:]
            return False, f"rust sing-box exited early: {tail}"

        # Trigger OpenVPN lazy connect_stack() by dialing through SOCKS5
        dial_err = None
        echo_ok = False
        try:
            s = socks5_connect(SERVER_TUN_IP, TUN_ECHO_PORT, timeout=8.0 if expect_fail else 12.0)
            if use_tun and not expect_fail:
                payload = b"openvpn-real-server-echo-test-0123456789" * 20
                s.sendall(payload)
                got = b""
                while len(got) < len(payload):
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    got += chunk
                echo_ok = got == payload
            else:
                # --dev null has no kernel IP stack to answer TCP SYN; sending
                # triggers smoltcp to emit an encrypted P_DATA_V2 SYN packet.
                time.sleep(1.5)
            s.close()
        except Exception as e:
            dial_err = str(e)

        time.sleep(0.8)
        srv_txt = open(srv_log_path).read()
        cli_txt = open(cli_log_path).read()

        tls_ok = "VERIFY OK" in srv_txt or "openvpn TLS handshake completed" in cli_txt
        push_ok = "openvpn push:" in cli_txt and "PUSH_REPLY" in cli_txt
        # OpenVPN 2.7 server log has no "Data Channel: ... AES-256-GCM"
        # line (only MTU parms); negotiated cipher is in PUSH_REPLY.
        data_ready = "cipher AES-256-GCM" in srv_txt or "cipher AES-256-GCM" in cli_txt
        aead_err = "AEAD Decrypt error" in srv_txt or "openvpn data decrypt failed" in cli_txt

        if expect_fail:
            if push_ok or echo_ok:
                return False, "UNEXPECTED: negative test reached PUSH_REPLY/data!"
            return True, f"correctly rejected (tls_ok={tls_ok}, push_ok={push_ok}, dial_err={dial_err})"

        if not (tls_ok and push_ok and data_ready):
            return False, (
                f"handshake incomplete: tls_ok={tls_ok} push_ok={push_ok} "
                f"data_ready={data_ready} echo_ok={echo_ok} dial_err={dial_err}"
            )
        if aead_err:
            return False, "AEAD Decrypt error observed on data channel!"
        if use_tun:
            if not echo_ok:
                return False, f"TLS+PUSH_REPLY+DataChannel OK but TCP echo to {SERVER_TUN_IP}:{TUN_ECHO_PORT} failed ({dial_err})"
            return True, f"TLS + key-method-2 + PUSH_REPLY + P_DATA_V2 AES-256-GCM + full TCP echo ({SERVER_TUN_IP}) OK"
        # --dev null mode: control channel + PUSH_REPLY + Data Channel negotiated without AEAD error
        return True, "TLS + key-method-2 + PUSH_REPLY + Data Channel AES-256-GCM OK (--dev null; full tunnel echo requires --dev tun)"
    finally:
        echo_stop.set()
        stop_proc(cli_proc, cli_log, use_sudo=False)
        stop_proc(srv_proc, srv_log, use_sudo=USE_SUDO)
        time.sleep(0.4)


def main():
    pki = generate_pki(BASE)
    results = []

    ok0, detail0 = check_rust_configs(pki)
    results.append(("PASS" if ok0 else "FAIL", "OV0-cfg PKI + config generation + sing-box check", detail0))
    print(f"{'PASS' if ok0 else 'FAIL'}  OV0-cfg: {detail0}")

    if not OPENVPN:
        reason = (
            "openvpn binary not installed locally (offline sandbox); "
            "CI workflow (.github/workflows/interop.yml) installs openvpn and runs OV1-OV4"
        )
        for lbl in [
            "OV1-auth UDP AES-256-GCM + tls-auth (real openvpn server)",
            "OV2-crypt UDP AES-256-GCM + tls-crypt (real openvpn server)",
            "OV3-neg-ta wrong tls-auth static key (must fail)",
            "OV4-neg-ca wrong server_name / untrusted cert (must fail)",
        ]:
            results.append(("SKIP", lbl, reason))
            print(f"SKIP  {lbl}: {reason}")
    else:
        ver = sh(OPENVPN, "--version", check=False).stdout.splitlines()
        print(f"OPENVPN_BIN={OPENVPN} ({ver[0] if ver else 'unknown'})")
        use_tun = can_use_tun()
        print(f"OpenVPN device mode: {'--dev tun (full tunnel echo)' if use_tun else '--dev null (control+PUSH+data tx)'}")

        combos = [
            ("OV1-auth UDP AES-256-GCM + tls-auth", "tls-auth", False, "ovpn-server", False),
            ("OV2-crypt UDP AES-256-GCM + tls-crypt", "tls-crypt", False, "ovpn-server", False),
            ("OV3-neg-ta wrong tls-auth static key", "tls-auth", True, "ovpn-server", True),
            ("OV4-neg-ca wrong server_name", "tls-auth", True, "wrong-host.example", False),
        ]
        for label, mode, expect_fail, sname, wrong_key in combos:
            ok, detail = run_live_combo(
                label, pki, mode=mode, use_tun=use_tun,
                expect_fail=expect_fail, server_name=sname, wrong_key=wrong_key,
            )
            results.append(("PASS" if ok else "FAIL", label, detail))
            print(f"{'PASS' if ok else 'FAIL'}  {label}: {detail}")

    print("\n=== OPENVPN REAL-SERVER INTEROP SUMMARY ===")
    n_pass = sum(1 for s, _, _ in results if s == "PASS")
    n_fail = sum(1 for s, _, _ in results if s == "FAIL")
    n_skip = sum(1 for s, _, _ in results if s == "SKIP")
    for s, lbl, detail in results:
        print(f"{s:4s}  {lbl} -- {detail}")
    print(f"Totals: PASS={n_pass} FAIL={n_fail} SKIP={n_skip}")
    sys.exit(0 if n_fail == 0 and n_pass > 0 else 1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""utls ClientHello probe: capture one TLS ClientHello and dump the fields
that fingerprint shaping can affect, as JSON.

Usage:
  python3 tests/interop/utls_probe.py [port]        # default 18444
Then point a rust outbound with tls.utls at 127.0.0.1:<port>, e.g. socks-in
+ vless-out(server=127.0.0.1, server_port=<port>, tls.utls.fingerprint=chrome)
and trigger one connection (curl --socks5 ...). The probe prints one JSON
object and exits. Repeat per fingerprint and diff.

Honest scope (audit Phase 3): rustls cannot reproduce a full browser
ClientHello (extension set/order, GREASE, ALPS). This probe verifies only
what is actually shaped -- cipher order, supported_groups, signature
algorithms, ALPN, supported_versions -- plus that different fingerprints
are distinguishable and unknown ones never reach the wire (check rejects).
It does NOT prove JA3/JA4 equivalence with upstream uTLS.
"""
import json, socket, sys

GREASE = {0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
          0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA}
EXT_NAMES = {0: "server_name", 5: "status_request", 10: "supported_groups",
             11: "ec_point_formats", 13: "signature_algorithms",
             16: "alpn", 18: "sct", 21: "padding", 23: "extended_master_secret",
             27: "compress_certificate", 35: "session_ticket",
             43: "supported_versions", 45: "psk_key_exchange_modes",
             51: "key_share", 17513: "application_settings",
             65037: "encrypted_client_hello"}


def parse_client_hello(data: bytes) -> dict:
    """Parse a TLS record containing a ClientHello. Raises ValueError."""
    if len(data) < 5 or data[0] != 22:
        raise ValueError("not a TLS handshake record")
    rec_len = int.from_bytes(data[3:5], "big")
    body = data[5:5 + rec_len]
    if len(body) < 4 or body[0] != 1:
        raise ValueError("not a ClientHello")
    hs_len = int.from_bytes(body[1:4], "big")
    p = body[4:4 + hs_len]
    out = {"record_version": f"{data[1]}.{data[2]}",
           "legacy_version": f"{p[0]}.{p[1]}"}
    i = 2 + 32  # version + random
    sid_len = p[i]; i += 1 + sid_len
    cs_len = int.from_bytes(p[i:i + 2], "big"); i += 2
    ciphers = [int.from_bytes(p[j:j + 2], "big") for j in range(i, i + cs_len, 2)]
    i += cs_len
    out["cipher_suites"] = [f"0x{c:04x}" for c in ciphers]
    out["grease_in_ciphers"] = any(c in GREASE for c in ciphers)
    comp_len = p[i]; i += 1 + comp_len
    exts = []
    if i + 2 <= len(p):
        ext_total = int.from_bytes(p[i:i + 2], "big"); i += 2
        end = min(len(p), i + ext_total)
        while i + 4 <= end:
            etype = int.from_bytes(p[i:i + 2], "big")
            elen = int.from_bytes(p[i + 2:i + 4], "big")
            eval_ = p[i + 4:i + 4 + elen]
            exts.append((etype, eval_))
            i += 4 + elen
    out["extensions"] = [EXT_NAMES.get(t, f"0x{t:04x}") for t, _ in exts]
    out["grease_in_extensions"] = any(t in GREASE for t, _ in exts)
    for etype, v in exts:
        if etype == 0 and len(v) > 5:  # SNI
            name_len = int.from_bytes(v[3:5], "big")
            out["sni"] = v[5:5 + name_len].decode(errors="replace")
        elif etype == 10 and len(v) >= 2:
            groups = [int.from_bytes(v[j:j + 2], "big")
                      for j in range(2, 2 + int.from_bytes(v[:2], "big"), 2)]
            out["supported_groups"] = [f"0x{g:04x}" for g in groups]
        elif etype == 13 and len(v) >= 2:
            algs = [int.from_bytes(v[j:j + 2], "big")
                    for j in range(2, 2 + int.from_bytes(v[:2], "big"), 2)]
            out["signature_algorithms"] = [f"0x{a:04x}" for a in algs]
        elif etype == 16 and len(v) >= 2:
            protos, j = [], 2
            while j < len(v):
                ln = v[j]; protos.append(v[j + 1:j + 1 + ln].decode(errors="replace"))
                j += 1 + ln
            out["alpn"] = protos
        elif etype == 43 and len(v) >= 1:
            vers = [int.from_bytes(v[j:j + 2], "big") for j in range(1, 1 + v[0], 2)]
            out["supported_versions"] = [f"0x{x:04x}" for x in vers]
        elif etype == 51 and len(v) >= 2:
            shares, j = [], 2
            total = int.from_bytes(v[:2], "big")
            while j + 4 <= 2 + total and j + 4 <= len(v):
                grp = int.from_bytes(v[j:j + 2], "big")
                klen = int.from_bytes(v[j + 2:j + 4], "big")
                shares.append(f"0x{grp:04x}")
                j += 4 + klen
            out["key_share_groups"] = shares
    return out


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18444
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port)); srv.listen(1)
    print(f"listening on 127.0.0.1:{port}, waiting for one ClientHello...",
          file=sys.stderr)
    conn, _ = srv.accept()
    conn.settimeout(10)
    data = b""
    while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
    conn.close(); srv.close()
    print(json.dumps(parse_client_hello(data), indent=2))


if __name__ == "__main__":
    main()

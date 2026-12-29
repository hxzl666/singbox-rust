# Interoperability Test Harnesses

This directory contains real-peer interoperability harnesses (self-to-self never counts).
All throwaway certificates, private keys, and static keys are generated at runtime under
`/tmp` (controlled by `INTEROP_WORKDIR`); no private keys or certificates are committed.

## 1. SS2022 UDP Multi-User (`ss2022_udp_multiuser.py`)

Verifies Shadowsocks 2022 UDP (SIP022) + Multi-User identity headers (SIP023) between this
repo's `sing-box` binary (`RUST_BIN`) and upstream `sing-box 1.14.11` (`UPSTREAM_BIN`).

### Matrix

Methods: `2022-blake3-aes-128-gcm` (16-byte PSKs) and `2022-blake3-aes-256-gcm` (32-byte PSKs).

| Combo | Direction | Auth | Verification |
|---|---|---|---|
| `A1` / `A2` | Rust client (`iPSK:uPSK1` / `iPSK:uPSK2`) -> Upstream server (`iPSK` + `users[]`) | Valid (2 distinct users) | Multi-packet + large-packet (13B..1350B) UDP echo round-trip + upstream log `[user1]`/`[user2]` |
| `B1` / `B2` | Upstream client (`iPSK:uPSK1` / `iPSK:uPSK2`) -> Rust server (`iPSK` + `users[]`) | Valid (2 distinct users) | Multi-packet + large-packet (13B..1350B) UDP echo round-trip |
| `C1` / `C3` | Rust client (wrong `uPSK` / wrong `iPSK`) -> Upstream server | Invalid | Must fail (0 replies, 0 packets forwarded to echo server) |
| `C2` / `C4` | Upstream client (wrong `uPSK` / wrong `iPSK`) -> Rust server | Invalid | Must fail (0 replies, 0 packets forwarded to echo server) |

### Not Tested / Unsupported

- `2022-blake3-chacha20-poly1305` multi-user: unsupported by SIP023 and upstream `sing-box`
  (AES-ECB separate/identity headers exist only for AES-GCM methods; both upstream and this
  repo explicitly reject multi-user on ChaCha20-Poly1305).
- Multi-hop SIP023 `destinations` relay UDP against upstream: covered by Rust unit tests,
  not yet in this harness.
- In seccomp-restricted sandboxes where unconnected UDP `sendto()` returns `EPERM`:
  - Both upstream Go `net.UDPConn.WriteToUDP` and Rust `direct` UDP outbound (`UdpSocket::send_to`)
    fail with `EPERM` on the forwarding leg. An explicit `upstream->upstream` control check runs
    first to confirm `sendto: operation not permitted`.
  - One-way wire decode, multi-user identity/auth, and negative rejection are still verified as
    explicit `PASS`/`FAIL` checks for both directions:
    - `A1`/`A2` (Rust client -> Upstream server): upstream log must identify exact `[user1]` /
      `[user2]` (never the other user) and target address before hitting direct-outbound `sendto`
      `EPERM`; negatives `C1`/`C3` must have no user connection and log `invalid request`.
    - `B1`/`B2` (Upstream client -> Rust server): Rust log must have zero invalid-packet /
      `unknown user identity` drops and reach `ss2022 udp inbound upstream send failed: Operation not permitted`
      (proving SIP022/SIP023 header + AEAD decode succeeded before the forwarding leg hit `EPERM`);
      negatives `C2`/`C4` must log `unknown user identity` drop and zero upstream send attempts.
  - The forwarding/reply round-trip legs of `A1`/`A2`/`B1`/`B2` are control-gated `SKIP` locally
    (only when `upstream->upstream` control confirms `EPERM`; otherwise `FAIL`).
  - In CI (`.github/workflows/interop.yml`, no `EPERM`), all 16 combos run full bidirectional
    round-trip `PASS`/`FAIL` with zero `SKIP`s.

### How to Run

```bash
cargo build -j1
UPSTREAM_BIN=/tmp/sing-box-1.14.11-linux-amd64/sing-box \
  python3 tests/interop/ss2022_udp_multiuser.py
```

Download upstream `sing-box 1.14.11` if absent:

```bash
curl -sL -o /tmp/up.tar.gz \
  https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-linux-amd64.tar.gz
tar -xzf /tmp/up.tar.gz -C /tmp
```

## 2. OpenVPN Real-Server Interop (`openvpn_interop.py`)

Verifies this repo's `openvpn` outbound against a real `openvpn` server binary (UDP,
`AES-256-GCM`, `SHA256`, `tls-auth` and `tls-crypt`).

### Matrix

| Combo | Server Mode | Verification |
|---|---|---|
| `OV0-cfg` | Config self-check (no `openvpn` needed) | Generates CA/server/client certs + 256B static keys in `/tmp`, validates `tls-auth`/`tls-crypt`/`plain` configs via `sing-box check -c`, verifies bad `key_direction=2` and missing `ca_path`/`cert_path`/`key_path`/`tls_auth_path`/`tls_crypt_path` fail loudly |
| `OV1-auth` | Real `openvpn` UDP (`AES-256-GCM`, `--tls-auth ta.key 0`, `--auth SHA256`) | TLS handshake, key-method-2, `PUSH_REPLY`, `P_DATA_V2` AES-256-GCM data channel (+ full TCP echo to `10.8.0.1` when `--dev tun` is permitted; `--dev null` otherwise) |
| `OV2-crypt` | Real `openvpn` UDP (`AES-256-GCM`, `--tls-crypt tc.key`) | Same as `OV1-auth` with `tls-crypt` control channel wrapping |
| `OV3-neg-ta` | Real `openvpn` UDP (`tls-auth`) + wrong client static key | Must fail handshake |
| `OV4-neg-ca` | Real `openvpn` UDP (`tls-auth`) + wrong client `server_name` | Must fail TLS server cert verification |

### How to Run

```bash
cargo build -j1
# Without openvpn installed: runs OV0-cfg (PASS) and marks OV1-OV4 as SKIP
python3 tests/interop/openvpn_interop.py

# With openvpn installed (root or passwordless sudo for --dev tun):
OPENVPN_USE_SUDO=1 python3 tests/interop/openvpn_interop.py
```

In CI (`.github/workflows/interop.yml`, job `openvpn-interop`), `ubuntu-latest` installs
`openvpn` via `apt-get` and runs with `OPENVPN_USE_SUDO=1` (`--dev tun`).

### Not Tested / Known Gaps

- OpenVPN TCP transport (`protocol: "tcp"`), `AES-128-CBC` / `AES-128-GCM` data ciphers,
  `--auth-user-pass` username/password auth, TAP/DHCP mode, and TLS key renegotiation are
  not yet covered by `openvpn_interop.py`.
- Local runs without `openvpn` installed cannot execute live server combos (`OV1`-`OV4`);
  they are marked `SKIP` locally and exercised in CI.

## 3. Existing Harnesses

- `harness.py`: Naive HTTP/2, HTTP/3, UoT v1/v2 interop vs upstream `sing-box 1.14.11`.
- `check_matrix.py`: `sing-box check` exit-code parity matrix vs upstream `sing-box 1.14.11`.
- `utls_probe.py`: uTLS ClientHello fingerprint probe.

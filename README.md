# singbox-rust (native kernel)

Pure Rust native sing-box compatible kernel. **No Concord dependency** —
engine, routing, DNS and protocols are implemented in this crate
(`crates/psiphon-rust` is our own Psiphon core, GPL-3.0-or-later).

## Usage

```sh
sing-box run -c config.json
sing-box check -c config.json
sing-box version
sing-box generate uuid|rand|reality-keypair|wg-keypair|tls-keypair|vapid-keypair|ech-keypair
```

Config format follows sing-box JSON (`inbounds` / `outbounds` /
`endpoints` / `route` / `dns`). See `examples/minimal.json`.

## Inbounds

socks, http, mixed, shadowsocks (AEAD + 2022, TCP+UDP, plugin),
vmess (AEAD, TCP+UDP), vless (TCP+UDP, xtls-rprx-vision,
mlkem768x25519plus encryption), trojan (TCP+UDP), anytls,
hysteria2, tuic, shadowtls (v1/v2/v3, detour), snell (v1-v5),
mieru (TCP+UDP), tun, tproxy, redirect

## Outbounds

direct, block, dns, selector, urltest, socks, http, shadowsocks
(AEAD + 2022 TCP+UDP, simple-obfs / v2ray-plugin), vmess (AEAD,
TCP+UDP), vless (TCP+UDP, vision, encryption), trojan (TCP+UDP),
anytls, naive (H2), hysteria2, tuic, shadowtls (v1/v2/v3),
snell (v1-v5), mieru (TCP+UDP), masque (CONNECT-UDP / CONNECT-TCP /
CONNECT-IP), wireguard, openvpn (UDP/TCP transport, client cert, AES-CBC+HMAC-SHA1 and AES-GCM data channel, TAP mode with DHCP/ARP; verified against a SoftEther/VPN Gate TCP node), psiphon (official server list,
egress_region, multi-instance; OSSH / TLS-OSSH / unfronted meek /
meek-HTTPS, udpgw UDP), tailscale endpoint is not implemented.

Transports: ws, httpupgrade, xhttp/splithttp, grpc (gun).
TLS: rustls, ALPN, insecure, custom CA, REALITY client+server
(vless/trojan/vmess/anytls, raw TCP only; X25519MLKEM768+X25519
key shares, dest splice on auth failure).
Route: sniff / resolve / hijack-dns actions, logical rules,
binary .srs rule sets, remote http/https rule sets.

## Known gaps (explicit errors, never faked)

- snell v6, mieru traffic_pattern, vless XUDP / multiplex,
  shadowsocks 2022 multi-user, v2ray-plugin mux/quic
- vision 0x02 direct: emit + receive-side unwrap implemented over plain
  TLS and REALITY (client+server, split read/write direct state; shared
  inner-TLS filter, TLS 1.3 ServerHello enables direct, otherwise writer
  ends padding with 0x01); 0x02 over vless-encryption/transport stays
  0x01 and a received 0x02 there errors explicitly
- ECH; REALITY limits: no uTLS fingerprint (rustls-shaped hello,
  `tls.utls.fingerprint` ignored), no dest ServerHello/record-length
  mimicry, no spider on auth failure (handshake errors instead),
  no ML-DSA-65 (vision 0x02 direct: see above)
- process/wifi/network_type route matchers (no metadata source),
  dns.rules, rule_set download_detour
- Upstream interop not yet verified for: shadowtls/snell/mieru
  vs official binaries, masque vs real servers, .srs vs official
  generated files, ech-keypair serialization
- REALITY interop verified 2026-12-24 on a Sydney host against official
  sing-box 1.14.11 and Xray 26.12.22: vless+REALITY inbound and outbound,
  with and without xtls-rprx-vision (inner HTTPS), all directions PASS;
  wrong short_id rejected, unauthenticated probe spliced to dest
  (verified dest certificate)

## Build / release

GitHub Actions (`.github/workflows/release.yml`) builds linux
gnu/musl x86_64/aarch64/armv7/arm, x86_64 windows,
macOS x86_64/aarch64 on tag push and publishes a GitHub Release
with sha256 sums.

License: GPL-3.0-or-later.

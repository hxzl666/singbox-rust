# singbox-rust (native kernel)

Pure Rust native sing-box compatible kernel. **No Concord dependency** —
engine, routing, DNS and protocols are implemented in this crate
(`crates/psiphon-rust` is our own Psiphon core, GPL-3.0-or-later).

## Usage

```sh
sing-box run -c config.json
sing-box check -c config.json
sing-box version
```

Config format follows sing-box JSON (`inbounds` / `outbounds` /
`endpoints` / `route` / `dns`). See `examples/minimal.json`.

## Inbounds

socks, http, mixed, shadowsocks, vmess, vless, trojan, anytls,
hysteria2, tuic, tun, tproxy, redirect

## Outbounds

direct, block, dns, selector, urltest, socks, http, shadowsocks
(AEAD + 2022 TCP), vmess (AEAD), vless, trojan, anytls, naive (H2),
hysteria2, tuic, masque (CONNECT-UDP), wireguard, openvpn, psiphon
(official server list, egress_region, multi-instance; OSSH / TLS-OSSH /
meek), tailscale endpoint is not implemented.

Transports: ws, httpupgrade, xhttp/splithttp, grpc (gun).
TLS: rustls, ALPN, insecure, custom CA, REALITY client (see code).

## Known gaps (explicit errors, never faked)

- shadowtls / snell / mieru: not implemented
- vless xtls-rprx-vision flow, vless encryption: not implemented
- shadowsocks 2022 UDP, ss plugin: not implemented
- masque connect-ip/tcp: CONNECT-UDP only
- route: sniff/resolve actions, process rules, binary .srs rule sets
- dns outbound hijack context, generate subcommands

## Build / release

GitHub Actions (`.github/workflows/release.yml`) builds linux
gnu/musl x86_64/aarch64/armv7, riscv64, windows x86_64/aarch64,
macOS x86_64/aarch64 and android aarch64 on tag push and publishes
a GitHub Release with sha256 sums.

License: GPL-3.0-or-later.

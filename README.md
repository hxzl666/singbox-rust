# singbox-rust

A native Rust implementation of a sing-box configuration-compatible core. The engine, routing, DNS, and protocols are all implemented within this repository; the binary name is `sing-box` and the package name is `singbox-native`; the bundled `crates/psiphon-rust` is an in-house Psiphon core.

Current version: **v0.4.5**. License: GPL-3.0-or-later.

## Installation

Prebuilt binaries are available on [GitHub Releases](https://github.com/hxzl666/singbox-rust/releases). Each release includes `SHA256SUMS.txt`; verify the hash after downloading before extracting and using. v0.4.5 assets:

| Platform | Asset |
|---|---|
| Linux x86_64 (musl / gnu) | `sing-box-v0.4.5-x86_64-unknown-linux-musl.tar.gz` / `-gnu.tar.gz` |
| Linux aarch64 (musl) | `sing-box-v0.4.5-aarch64-unknown-linux-musl.tar.gz` |
| Linux armv7 / arm (musl) | `sing-box-v0.4.5-armv7-unknown-linux-musleabihf.tar.gz` / `arm-unknown-linux-musleabi.tar.gz` |
| Windows x86_64 | `sing-box-v0.4.5-x86_64-pc-windows-msvc.zip` |
| macOS x86_64 / aarch64 | `sing-box-v0.4.5-x86_64-apple-darwin.tar.gz` / `aarch64-apple-darwin.tar.gz` |

To upgrade, download the latest release and replace the binary (upgrade only, no downgrade); back up the old binary and configuration before replacing, and run `check` before restarting the service.

Build from source (depends on `ring`, which includes C/assembly; cross-compilation requires a target-platform C toolchain):

```sh
cargo build --release
./target/release/sing-box version
```

## Usage

```sh
sing-box run -c config.json     # Run (defaults to run if subcommand is omitted; defaults to reading config.json)
sing-box check -c config.json   # Validate configuration only
sing-box version                # Version (same as -v / --version)
sing-box generate uuid|rand|reality-keypair|wg-keypair|tls-keypair|vapid-keypair|ech-keypair
```

- `-D` / `--directory` specifies the working directory; `--config` is equivalent to `-c`.
- Log level is controlled by the `RUST_LOG` environment variable; the `log` section in the configuration currently has no effect.
- Configuration is standard JSON and **does not support comments**.

The configuration structure follows sing-box JSON: `inbounds` / `outbounds` / `endpoints` / `route` / `dns`. See [`examples/minimal.json`](examples/minimal.json) for a minimal example:

```json
{
  "inbounds": [
    { "type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 2080 }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" },
    { "type": "psiphon", "tag": "psi-us", "egress_region": "US" }
  ],
  "route": { "final": "psi-us" }
}
```

## Features

### Inbounds

socks, http, mixed, shadowsocks (AEAD + 2022, TCP+UDP, plugins), vmess (AEAD, TCP+UDP), vless (TCP+UDP, XUDP, xtls-rprx-vision, mlkem768x25519plus encryption), trojan (TCP+UDP), anytls, naive (H1/H2/H3, padding, UoT v1/v2), hysteria (v1, xplus obfs, TCP+UDP), hysteria2, tuic, shadowtls (v1/v2/v3, detour), snell (v1–v6), mieru (TCP+UDP), tun, tproxy, redirect (the last three are Linux-only).

### Outbounds

direct, block, dns, selector, urltest, socks, http, shadowsocks (AEAD + 2022 TCP+UDP, simple-obfs / v2ray-plugin), vmess (AEAD, TCP+UDP), vless (TCP+UDP, XUDP, vision, encryption), trojan (TCP+UDP), anytls, naive (H2/H3, padding, UoT v1/v2), hysteria (v1, xplus obfs, TCP+UDP), hysteria2, tuic, shadowtls (v1/v2/v3), snell (v1–v6), mieru (TCP+UDP), masque (CONNECT-UDP / CONNECT-TCP / CONNECT-IP), wireguard, openvpn, psiphon.

- **openvpn**: UDP/TCP transport, client certificates, AES-CBC+HMAC-SHA1 and AES-GCM data channels, TAP mode (DHCP/ARP); field-tested against SoftEther/VPN Gate TCP nodes. Long-lived sessions may expire and require restarting the process to recover; automatic keepalive/reconnection is not yet implemented.
- **psiphon**: official server list, egress region `egress_region`, parallel multi-instance support (independent instances per tag, capable of connecting to different countries simultaneously); protocols OSSH / TLS-OSSH / unfronted meek / meek-HTTPS, UDP via udpgw. fronted meek / inproxy are not integrated.
- Outbound `detour` is only supported for shadowsocks / shadowtls / snell / mieru / naive (TCP/H2 only; QUIC+detour returns an error); specifying it on other types returns an error.
- tailscale endpoint is not implemented.

### Transports & TLS

- Transports: ws, httpupgrade, xhttp/splithttp, grpc (gun). xhttp uses the Xray wire format (stream-one / stream-up / packet-up / auto) over HTTP/1.1, HTTP/2 and HTTP/3 (QUIC): TLS defaults to ALPN `[h2, http/1.1]`, `alpn: ["h3"]` selects QUIC, `alpn: ["http/1.1"]` pins HTTP/1.1, and REALITY forces HTTP/2. Xray `extra` parameters (xPadding*, sc*, xmux, placements, downloadSettings, h2Params) are parsed and wired; unknown or illegal fields are rejected with an explicit error instead of being ignored.
- TLS: rustls, ALPN, insecure, custom CA; client ECH (static PEM `config`/`config_path` over TCP, QUIC, and naive H2/H3 outbounds using pure-Rust RFC 9180 X25519 + P-256 HPKE; no dynamic DNS fetch or server decryption); REALITY client + server (vless/trojan/vmess/anytls, raw TCP; X25519MLKEM768+X25519 key share; failed authentication splices to dest).
- REALITY interoperability was tested on 2026-12-24 on a Sydney host against official sing-box 1.14.11 and Xray 26.12.22: vless+REALITY inbound/outbound, with and without xtls-rprx-vision (inner HTTPS), passed in all directions; invalid short_id is rejected, and unauthenticated probes splice to dest (certificate verified).

### Routing & DNS

- Routing: sniff / resolve / hijack-dns actions, logical rules, binary `.srs` rule sets, remote http/https rule sets.
- DNS: local, udp (including TC fallback to TCP), tcp, tls (DoT), https (DoH), fakeip (IPv4 only), and 4 strategies.

## Known Limitations

Principle: unsupported features return explicit errors rather than being silently ignored or producing faked results.

- **Not interoperability-tested against upstream**: vless XUDP (`cmd=3`, Mux.Cool UDP subset; loopback-tested only; GlobalID is random per outbound session / echoed inbound without cross-connection reuse; `packetaddr`, general mux, and VMess XUDP remain explicit errors), hysteria (v1) against official sing-box / hysteria v1 binaries (loopback-tested only; congestion control uses this kernel's Brutal-like approximation, not official Brutal; port hopping `server_ports`/`hop_interval` and array-form `network` return explicit errors), shadowtls / snell (including v6 shaping modes `default`/`unshaped`/`unsafe-raw`, `userkey` multi-user, and UDP over TCP — official Snell v6 wire details are proprietary/unverified so v6 framing is a self-consistent approximation, loopback-tested only, never claiming byte-level compatibility with official `snell-server` or `sing-box` 1.14; **WARNING**: `unsafe-raw` disables encryption and traffic shaping and must ONLY be used inside an already-encrypted trusted tunnel; non-v6 `userkey` and `multi_user_authentication` return explicit errors) / mieru against official binaries, masque against real servers, `.srs` against officially generated files, `generate ech-keypair` serialization, psiphon udpgw against official servers, and openvpn against standard OpenVPN servers (including tls-crypt).
- **Protocol gaps**: mieru traffic_pattern, vless multiplex, v2ray-plugin mux/quic, anytls multi-stream per session, wireguard multiple peers in parallel.
- **Vision 0x02 direct**: implemented bidirectionally for plain TLS and REALITY over raw TCP; stays at 0x01 when using vless encryption or non-TCP transports, and explicitly errors if 0x02 is received.
- **TLS ECH (client PEM subset only)**: client-side ECH with static `ech.config` / `ech.config_path` (`"ECH CONFIGS"` PEM) is wired for TCP TLS, QUIC outbounds (hysteria/hysteria2/tuic/xhttp H3), and `naive` outbound (H2 + H3) using pure-Rust RFC 9180 base-mode HPKE (`DHKEM(X25519, HKDF-SHA256)` and `DHKEM(P-256, HKDF-SHA256)` + `HKDF-SHA256` + `AES-128-GCM` / `AES-256-GCM` / `ChaCha20Poly1305`). An RFC 9460 DNS `HTTPS`/`SVCB` `ech` SvcParam wire parser is included as a unit-tested helper, but dynamic DNS HTTPS-RR fetch (`query_server_name` / config-less ECH) is not wired and fails loudly; server-side ECH decryption (inbound `ech.enabled` / `key` / `key_path`), deprecated flags (`pq_signature_schemes_enabled` / `dynamic_record_sizing_disabled`), `shadowtls` outbound ECH, and combinations with `utls` / `reality` / `disable_sni` / `max_version < 1.3` also fail loudly. RFC 9180 KATs and loopback TCP ClientHello capture/decrypt tested only; not yet interop-tested against upstream sing-box.
- **uTLS is best-effort rustls shaping, not a browser fingerprint.** `tls.utls.fingerprint` (including `chrome`) does **not** produce a Chrome-identical ClientHello and does **not** claim JA3/JA4 equivalence with any browser:

  | Aspect | Status |
  |---|---|
  | Profile validation + aliases (`chrome_psk`/`chrome_pq`/etc. resolve to plain `chrome` shaping — their PSK/post-quantum/padding/shuffle variant behaviour is not simulated and warns once; `random` picks chrome/firefox/safari per process, `randomized` reshuffles cipher/kx order per connection; unknown names are explicit errors) | implemented (validation) / approximate (shaping) |
  | Cipher-suite order (ring-supported suites only) | approximate |
  | Key-exchange group order / key_share group | approximate (order only; rustls chooses the share) |
  | Protocol versions, default ALPN | approximate |
  | GREASE values, extension set/order, ALPS, browser GREASE ECH | not implemented; per-profile unsupported extensions rustls cannot send (e.g. NPN 13172 / ChannelID 30031 on 360/qq, ALPS 17513) and uncontrollable extension order are classified and named in the one-time warning (for `randomized`, from the actual generated template); explicit `tls.ech` cannot combine with `tls.utls` |
  | Byte-level ClientHello, JA3/JA4 equivalence | not implemented, never claimed |
  | QUIC / REALITY / shadowtls transports | shaping not applied; one-time warning, standard rustls ClientHello |

  On plain TLS, shaping is per-profile cipher-suite, key-exchange group, and protocol-version order plus default ALPN, with a one-time warning per fingerprint stating it is not JA3/JA4-equivalent. HTTP/1.1-only transports `ws`/`httpupgrade`/`xhttp` pin `http/1.1` ALPN when no explicit ALPN is set.
- **Hysteria2 Chrome QUIC parrot (`disable_chrome_parrot`) is an approximation on stock `quinn`/`rustls`**, enabled by default on `hysteria2` outbounds (absent/`null`/`false` = on, `true` = off; non-bool and inbound usage fail loudly) with a one-time approximation warning. It shapes QUIC transport parameters (30s idle, 6/15 MiB windows, 100/103 streams, 1250 MTU), 8-byte random initial destination CID, zero-length source CID on hy2 client endpoints, and TLS 1.3 ClientHello cipher/kx/8-scheme signature-algorithm order with 0-RTT/resumption disabled. It does **not** claim byte-level Chrome QUIC or JA4 equivalence: Initial packet chaos/CRYPTO splitting, Chrome transport-parameter encoding/GREASE, `X25519MLKEM768` key share, `rsa_pkcs1_sha1`, ALPS, `trust_anchors`, ECH GREASE, per-connection extension shuffling, and Brotli certificate compression are not implemented on stock `quinn`/`rustls`. Loopback-tested only; not interop-tested against upstream sing-box or real Chrome.
- **REALITY** does not mimic dest ServerHello/packet lengths, does not spider on authentication failure, and has no ML-DSA-65.
- **Routing/DNS**: matchers without metadata sources such as process/wifi/network_type do not match; no `dns.rules`, no DNS cache; remote rule sets have no `download_detour`; no Clash API / experimental control interface, so selector cannot be dynamically switched via API.
- **Transparent proxy**: tun/tproxy/redirect are Linux-only and have not been fully verified in a real root/routing environment; tun TCP is a minimal userspace state machine.
- **Shadowsocks 2022 multi-user / multi-layer**: single-layer multi-user (inbound `password`=iPSK + `users[]` uPSK) for `2022-blake3-aes-128/256-gcm` (chacha multi-user is an explicit error), and multi-layer relay via inbound `destinations[]` (`password`=iPSK1, destinations carry iPSK2 to the final server; client password `iPSK1:iPSK2:uPSK`). `users`+`destinations` combined, a chain inside `users[].password`, destinations on classic/chacha methods, destinations on an outbound, and plugin+destinations are explicit config errors. Not a claim of full sing-box alignment: `managed`/SSM dynamic users are not implemented, and interop of the relay path against official sing-box 1.14.11 was not re-verified in this change (loopback-tested only).
- **TUN**: unsupported upstream parameters (`strict_route`, `stack=gvisor/mixed`, `auto_redirect`, `multi_queue`, `netns`, `*_uid`/`*_interface`/`*_package` filters, `route_*_set`, `iproute2_table/rule_index`, non-empty `platform`, and unknown fields) are loud config errors naming the parameter. On SIGTERM/SIGINT, `serve_tun` best-effort deletes installed routes and downs the link via a process registry; SIGKILL cannot clean up (routes via the tun device vanish with it, exclude routes may remain). DNS hijack divergence: traffic to a `dns_hijack_addrs` address on port 53 is answered by `router.dns_client()` before route rules are consulted (TCP and UDP), bypassing route rules; non-hijack TUN traffic goes through `router.route`/`route_decision` (which still supports route-level `hijack-dns` for UDP).
- **Configuration generation script notice**: if an external script is used to regenerate the configuration, manually added inbounds/outbounds (such as psiphon, openvpn, or extra port inbounds) may be overwritten and lost; verify the full inbound list after generation before restarting.

## Build & Release

GitHub Actions (`.github/workflows/release.yml`) builds 8 targets on tag push (Linux musl x86_64/aarch64/armv7/arm, Linux gnu x86_64, Windows x86_64, macOS x86_64/aarch64) and publishes a Release with SHA256 checksums; manual build triggers are also supported (publishing occurs only on tag push).

## Repository Structure

- `src/`: Core (engine, routing, DNS, protocols, transports, REALITY, TUN)
- `crates/psiphon-rust/`: Psiphon core
- `examples/`: Configuration examples

## License

GPL-3.0-or-later (including the bundled psiphon-rust).

# singbox-rust

A native Rust implementation of a sing-box configuration-compatible core. The engine, routing, DNS, and protocols are all implemented within this repository; the binary name is `sing-box` and the package name is `singbox-native`; the bundled `crates/psiphon-rust` is an in-house Psiphon core.

Current version: **v0.4.13**. License: GPL-3.0-or-later.

## Installation

Prebuilt binaries are available on [GitHub Releases](https://github.com/hxzl666/singbox-rust/releases). Each release includes `SHA256SUMS.txt`; verify the hash after downloading before extracting and using. v0.4.13 assets:

| Platform | Asset |
|---|---|
| Linux x86_64 (musl / gnu) | `sing-box-v0.4.13-x86_64-unknown-linux-musl.tar.gz` / `-gnu.tar.gz` |
| Linux aarch64 (musl) | `sing-box-v0.4.13-aarch64-unknown-linux-musl.tar.gz` |
| Linux armv7 / arm (musl) | `sing-box-v0.4.13-armv7-unknown-linux-musleabihf.tar.gz` / `arm-unknown-linux-musleabi.tar.gz` |
| Windows x86_64 | `sing-box-v0.4.13-x86_64-pc-windows-msvc.zip` |
| macOS x86_64 / aarch64 | `sing-box-v0.4.13-x86_64-apple-darwin.tar.gz` / `aarch64-apple-darwin.tar.gz` |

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

socks, http, mixed, shadowsocks (AEAD + 2022, TCP+UDP, plugins), vmess (AEAD, TCP+UDP), vless (TCP+UDP, XUDP, xtls-rprx-vision, mlkem768x25519plus encryption), trojan (TCP+UDP), anytls, naive (H1/H2/H3, padding, UoT v1/v2), hysteria (v1, xplus obfs, TCP+UDP), hysteria2, tuic, shadowtls (v1/v2/v3, detour), snell (v1–v5, v6 approximation — see Known Limitations), mieru (TCP+UDP), tun, tproxy, redirect (the last three are Linux-only).

### Outbounds

direct, block, dns, selector, urltest, socks, http, shadowsocks (AEAD + 2022 TCP+UDP, simple-obfs / v2ray-plugin), vmess (AEAD, TCP+UDP), vless (TCP+UDP, XUDP, vision, encryption), trojan (TCP+UDP), anytls, naive (H2/H3, padding, UoT v1/v2), hysteria (v1, xplus obfs, TCP+UDP), hysteria2, tuic, shadowtls (v1/v2/v3), snell (v1–v5, v6 approximation), mieru (TCP+UDP), ssh, masque (CONNECT-UDP / CONNECT-TCP / CONNECT-IP), wireguard, openvpn, psiphon.

- **openvpn**: UDP/TCP transport, client certificates, AES-CBC+HMAC-SHA1 and AES-GCM data channels, TAP mode (DHCP/ARP); field-tested against SoftEther/VPN Gate TCP nodes. Long-lived sessions may expire and require restarting the process to recover; automatic keepalive/reconnection is not yet implemented.
- **psiphon**: official server list, egress region `egress_region`, parallel multi-instance support (independent instances per tag, capable of connecting to different countries simultaneously); protocols OSSH / TLS-OSSH / unfronted meek / meek-HTTPS, UDP via udpgw. fronted meek / inproxy are not integrated.
- Outbound `detour` is only supported for shadowsocks / shadowtls / snell / mieru / naive (TCP/H2 only; QUIC+detour returns an error); specifying it on other types returns an error.
- **ssh** outbound: TCP-only, password/private-key auth, host-key verification; loopback-tested, interop against OpenSSH sshd not yet verified. Empty algorithm lists use russh defaults rather than Go x/crypto/ssh defaults (labelled approximation).
- **hysteria2**: masquerade (file/proxy/string), port hopping (`server_ports`/`hop_interval`), and Realm rendezvous are wired and loopback-tested; approximations and interop gaps are listed under Known Limitations. Brutal congestion control in v0.4.13 is this kernel's own approximation, not yet a 1:1 port of upstream sing-quic Brutal (see Unreleased).
- tailscale endpoint is not implemented (explicit error).

### Transports & TLS

- Transports: ws, httpupgrade, xhttp/splithttp, grpc (gun). xhttp uses the Xray wire format (stream-one / stream-up / packet-up / auto) over HTTP/1.1, HTTP/2 and HTTP/3 (QUIC): TLS defaults to ALPN `[h2, http/1.1]`, `alpn: ["h3"]` selects QUIC, `alpn: ["http/1.1"]` pins HTTP/1.1, and REALITY forces HTTP/2. Xray `extra` parameters (xPadding*, sc*, xmux, placements, downloadSettings, h2Params) are parsed and wired; unknown or illegal fields are rejected with an explicit error instead of being ignored.
- TLS: rustls, ALPN, insecure, custom CA; REALITY client + server (vless/trojan/vmess/anytls, raw TCP; X25519MLKEM768+X25519 key share; failed authentication splices to dest).
- REALITY interoperability was tested on 2026-12-24 on a Sydney host against official sing-box 1.14.11 and Xray 26.12.22: vless+REALITY inbound/outbound, with and without xtls-rprx-vision (inner HTTPS), passed in all directions; invalid short_id is rejected, and unauthenticated probes splice to dest (certificate verified).

### Routing & DNS

- Routing: sniff / resolve / hijack-dns actions, logical rules, binary `.srs` rule sets, remote http/https rule sets, process matchers (Linux-only, procfs-based approximation).
- DNS: local, udp (including TC fallback to TCP), tcp, tls (DoT), https (DoH), quic (DoQ) and h3 (DoH3) wired with interop pending, fakeip (IPv4/IPv6), DNS rules and response cache, and 4 strategies. DHCP/mDNS DNS types are explicit errors.
- Experimental: Clash API subset (REST + WebSocket traffic/logs/connections, Bearer secret, external UI) and upstream-compatible bbolt v2 `cache_file` persistence (`selected`, `clash_mode`, FakeIP v4/v6 + `fakeip_metadata`, `store_dns`, `store_rdrc`/`rdrc_timeout`, and remote `rule_set` ETag caching, with automatic legacy JSON migration).

## Known Limitations

Principle: unsupported features return explicit errors rather than being silently ignored or producing faked results.

- **Not interoperability-tested against upstream**: vless XUDP (`cmd=3`, Mux.Cool UDP subset; loopback-tested only; GlobalID is random per outbound session / echoed inbound without cross-connection reuse; `packetaddr`, general mux, and VMess XUDP remain explicit errors), hysteria (v1) against official sing-box / hysteria v1 binaries (loopback-tested only; congestion control uses this kernel's Brutal-like approximation, not official Brutal; port hopping `server_ports`/`hop_interval` and array-form `network` return explicit errors), shadowtls / snell / mieru against official binaries, masque against real servers, `.srs` against officially generated files, `generate ech-keypair` serialization, psiphon udpgw against official servers, and openvpn against standard OpenVPN servers (including tls-crypt).
- **Protocol gaps / approximations**: snell v6 wire format is a self-consistent approximation (official format is proprietary; not interop-verified against snell-server/Surge), mieru traffic_pattern, vless multiplex, v2ray-plugin mux/quic, anytls multi-stream per session, wireguard multiple peers in parallel, Chrome QUIC parrot and uTLS shaping (not JA3/JA4-equivalent), masquerade size caps and HTTP/1.1 proxy mode, port-hopping `hop_interval` below 5s clamped to 5s, XUDP Mux.Cool subset. See `docs/FEATURE-GAP.md` for the full labelled list.
- **Vision 0x02 direct**: implemented bidirectionally for plain TLS and REALITY over raw TCP; stays at 0x01 when using vless encryption or non-TCP transports, and explicitly errors if 0x02 is received.
- **ECH**: client-side static PEM config wired for TCP/QUIC/naive (RFC 9180 HPKE); server-side ECH decryption, dynamic DNS HTTPS-RR fetch, and combinations with uTLS/REALITY are explicit errors; upstream interop pending.
- **uTLS is best-effort rustls shaping, not a browser fingerprint.** `tls.utls.fingerprint` (including `chrome`) does **not** produce a Chrome-identical ClientHello and does **not** claim JA3/JA4 equivalence with any browser:

  | Aspect | Status |
  |---|---|
  | Profile validation + aliases (`chrome_psk`/`chrome_pq`/etc. resolve to plain `chrome` shaping — their PSK/post-quantum/padding/shuffle variant behaviour is not simulated and warns once; `random` picks chrome/firefox/safari per process, `randomized` reshuffles cipher/kx order per connection; unknown names are explicit errors) | implemented (validation) / approximate (shaping) |
  | Cipher-suite order (ring-supported suites only) | approximate |
  | Key-exchange group order / key_share group | approximate (order only; rustls chooses the share) |
  | Protocol versions, default ALPN | approximate |
  | GREASE values, extension set/order, ALPS, ECH | not implemented; per-profile unsupported extensions rustls cannot send (e.g. NPN 13172 / ChannelID 30031 on 360/qq, ALPS 17513) and uncontrollable extension order are classified and named in the one-time warning (for `randomized`, from the actual generated template) |
  | Byte-level ClientHello, JA3/JA4 equivalence | not implemented, never claimed |
  | QUIC / REALITY / shadowtls transports | shaping not applied; one-time warning, standard rustls ClientHello |

  On plain TLS, shaping is per-profile cipher-suite, key-exchange group, and protocol-version order plus default ALPN, with a one-time warning per fingerprint stating it is not JA3/JA4-equivalent. HTTP/1.1-only transports `ws`/`httpupgrade`/`xhttp` pin `http/1.1` ALPN when no explicit ALPN is set.
- **REALITY** does not mimic dest ServerHello/flight lengths; `spider_x` is a single-GET HTTP/1.1 approximation of Xray's crawler; ML-DSA-65 is an explicit error.
- **Routing/DNS**: package/Wi-Fi/network_type matchers are explicit errors; process matchers are Linux-only; remote rule sets have no `download_detour`. V2Ray QUIC transport and gVisor/mixed TUN stacks are explicit errors.
- **Transparent proxy**: tun/tproxy/redirect are Linux-only and have not been fully verified in a real root/routing environment; tun TCP is a minimal userspace state machine.
- **Shadowsocks 2022 multi-user / multi-layer**: single-layer multi-user (inbound `password`=iPSK + `users[]` uPSK) for `2022-blake3-aes-128/256-gcm` (chacha multi-user is an explicit error), and multi-layer relay via inbound `destinations[]` (`password`=iPSK1, destinations carry iPSK2 to the final server; client password `iPSK1:iPSK2:uPSK`). `users`+`destinations` combined, a chain inside `users[].password`, destinations on classic/chacha methods, destinations on an outbound, and plugin+destinations are explicit config errors. Not a claim of full sing-box alignment: `managed`/SSM dynamic users are not implemented, and interop of the relay path against official sing-box 1.14.11 was not re-verified in this change (loopback-tested only).
- **TUN**: unsupported upstream parameters (`strict_route`, `stack=gvisor/mixed`, `auto_redirect`, `multi_queue`, `netns`, `*_uid`/`*_interface`/`*_package` filters, `route_*_set`, `iproute2_table/rule_index`, non-empty `platform`, and unknown fields) are loud config errors naming the parameter. On SIGTERM/SIGINT, `serve_tun` best-effort deletes installed routes and downs the link via a process registry; SIGKILL cannot clean up (routes via the tun device vanish with it, exclude routes may remain). DNS hijack divergence: traffic to a `dns_hijack_addrs` address on port 53 is answered by `router.dns_client()` before route rules are consulted (TCP and UDP), bypassing route rules; non-hijack TUN traffic goes through `router.route`/`route_decision` (which still supports route-level `hijack-dns` for UDP).
- **Configuration generation script notice**: if an external script is used to regenerate the configuration, manually added inbounds/outbounds (such as psiphon, openvpn, or extra port inbounds) may be overwritten and lost; verify the full inbound list after generation before restarting.

## Unreleased (not in v0.4.13)

The following items are merged on the development/integration branch (`merge/p0-batch1-20261231`), are **not** part of the v0.4.13 release, and **have not been released yet** (do not assume they are present in published v0.4.13 binaries). They will move into Features only when a release containing them is published:

- **hysteria2 Brutal congestion control (upstream 1:1 port)**: ported state-for-state from upstream `apernet/hysteria` / `sing-quic` onto minimally patched vendored `quinn-proto 0.11.19` (`crates/quinn-proto`: `cwnd = 2*BDP*comp`, transport-level independent `Pacer`, exact ack-eliciting packet counting, RTO no-op, no slow start; application-layer `Hy2RateLimiter` removed). Unit, loopback, and Loom seqlock tests pass; **unverified**: merged-branch CI `hy2-brutal-netem` re-run and real-host netem verification are pending.
- **WARP split-stack outbound (`type: "warp"`)**: three split-stack modes (`native4-warp6`, `warp4-native6`, `warp-dual`), fail-closed per-family `EgressConstraint` / `DialContext` (no cross-family fallback), 6 DNS leak surfaces closed (`BootstrapResolver`, tunnel DNS detour, constraint-scoped DNS cache isolation), `ip_version` (`4`/`6`) route rule matcher, and pure-Rust `sing-box warp register|rotate|status` CLI. Unit and local tests pass; **unverified**: live Cloudflare WARP API and real-egress / real-host E2E are pending.
- **Tor outbound (`type: "tor"`)**: embedded `arti-client =0.49.0` (TCP-only, UDP returns an explicit error; lazy bootstrap by default, RFC 7686 `.onion` local DNS NXDOMAIN guard, 4 `circuit_isolation` modes, upstream 1.14 field alignment; raises effective MSRV to Rust 1.92). **C-dependency exemption**: `tor-dirmgr` unconditionally requires `rusqlite`, so `arti-client` enables `static-sqlite` (`rusqlite/bundled` → `libsqlite3-sys 0.40.0`, statically linked with no runtime `libsqlite3` dependency) as the sole C-dependency exemption beyond `ring` — no external `tor` process is spawned and all other C bindings remain prohibited. Unit and local tests pass; **unverified**: live Tor network and real `.onion` egress E2E are pending.
- **PPP engine & MS-SSTP inbound/outbound (`type: "sstp"`)**: transport-agnostic PPP module (`src/ppp/`: LCP/PAP/CHAP/MS-CHAPv2/MPPE/IPCP/IPv6CP/CCP) and native MS-SSTP inbound + outbound (mandatory TLS, mandatory constant-time Crypto Binding with HLAK/CMK, HTTP duplex framing, per-session isolated inbound TUN loop, O(1) address pool leases, source-IP ACL; zero external `sstpc`/`pppd` processes). Unit and local loopback E2E pass; **unverified**: real-host interoperability against Windows RRAS / SoftEther / VPN Gate is pending.
- **Companion management script rename (`s-box-script`)**: the external Linux node-management script repository was renamed from `hxzl666/singbox` to `hxzl666/s-box-script` (updated install/uninstall URLs and atomic config management; external companion repository, not bundled in the `sing-box` binary).
- **Pending verification summary**: real-egress tests (WARP live API/egress, Tor live network/`.onion`, MS-SSTP against Windows RRAS/SoftEther) and CI netem/interop runs (`hy2-brutal-netem`, `vision-reality-interop`) on the merged branch remain pending on CI / real hosts.

## Build & Release

GitHub Actions (`.github/workflows/release.yml`) builds 8 targets on tag push (Linux musl x86_64/aarch64/armv7/arm, Linux gnu x86_64, Windows x86_64, macOS x86_64/aarch64) and publishes a Release with SHA256 checksums; manual build triggers are also supported (publishing occurs only on tag push).

## Repository Structure

- `src/`: Core (engine, routing, DNS, protocols, transports, REALITY, TUN)
- `crates/psiphon-rust/`: Psiphon core
- `examples/`: Configuration examples

## License

GPL-3.0-or-later (including the bundled psiphon-rust).

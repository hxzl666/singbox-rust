# `singbox-rust` (v0.2.2)

A clean-room Rust `sing-box` 1.12-compatible proxy core (`sing-box` binary) backed by the Concord Rust proxy engine (`GPL-3.0-or-later`).

## Features (v0.2.2)

- **CLI**: `sing-box run`, `sing-box check [--json]`, `sing-box version` (`-V`/`--version`), `sing-box format [-w|--check]`
- **Strict JSONPath Diagnostics**: Zero-silent-ignore key-tracking parser (`ObjectCursor`) + Concord Engine Dry-Run Gate (`load_raw`, zero-quarantine, zero-skipped-listener, zero-warning, `build_outbound`, `server::build`, fail-closed `tsnet` availability gate).
- **Local Inbounds**: `socks`, `http`, `mixed`, `tproxy`, `redirect`, `tun` (single TUN inbound; `auto_redirect: true` and `endpoint_independent_nat: true` rejected explicitly).
- **Server Protocol Inbounds (10 types)**: `anytls` (with `padding_scheme`), `hysteria2` (`salamander`/`gecko` obfs, `proxy`/`file` masquerade, bandwidth limits), `vmess` (WS/gRPC/TLS/plain, AEAD-only), `vless` (Vision/REALITY/XHTTP/ML-KEM `decryption`), `trojan` (TLS/REALITY/WS/gRPC), `shadowsocks` (AEAD + SS-2022 multi-user), `tuic` (v5), `shadowtls` (v1–v3 detour-folded onto inner listeners), `mieru` (TCP/UDP), `snell` (v1–v6). Local PEM `certificate_path` / `key_path` / `ech.key_path` are validated and inlined during config translation.
- **Outbounds (21 types) & `endpoints[]`**:
  - Core & Groups: `direct`, `block`, `dns`, `selector`, `urltest`
  - Protocols: `vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`, `wireguard`, `socks`, `http`, `anytls`, `naive` (HTTPS/H2 & QUIC/H3), `shadowtls` (v1–v3 detour-folded onto `shadowsocks`/`snell`/`vmess`/`vless`/`trojan`/`anytls`), `mieru` (TCP/UDP + `port_range`), `snell` (v1–v6), `masque` (`h3-ip` & `h3-l4proxy`), `openvpn` (UDP/TCP, `tls-auth`/`tls-crypt`/`tls-crypt-v2`, cert or username/password; see below)
  - `endpoints[]`: `wireguard`, `masque`, and `tailscale` (explicit fail-closed `engine_unsupported` gate when `libconcord_tsnet.so` is unavailable)
- **Xray Extensions (Outbound + Server Inbound)**:
  - VLESS Vision (`xtls-rprx-vision`, `xtls-rprx-vision-udp443`)
  - TLS REALITY (`public_key`/`private_key`, `short_id`, `support_x25519_mlkem768`)
  - XHTTP (`auto`, `stream-one`, `stream-up`, `packet-up`, top-level `x_padding_bytes` / `sc_max_each_post_bytes` / `sc_min_posts_interval_ms` and `extra` `camelCase` wrapper, `xmux`, `downloadSettings`)
  - VLESS ML-KEM-768 `encryption` / `decryption`
  - uTLS Fingerprints (`chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `360`, `qq`, `random`, `randomized`, `chrome120`, `firefox120`, `safari16`)
  - Multiplex (`h2mux`, `smux`, `yamux`, `padding`, `brutal`)
- **`sing-box` 1.12 Routing, DNS & `.srs` Rule-Sets**:
  - `route.default_domain_resolver` (string or object) & per-outbound `domain_resolver` (`proxy-server-nameserver-policy`)
  - `ip_version` (`4`/`6`), `ip_is_private`, `source_ip_is_private`, `auth_user`, `source_port_range`, `process_path_regex`, `rule_set_ip_cidr_match_source`, `route.find_process`, logical `and`/`or` rules, match-all action-only rules (`route`, `reject`, `hijack-dns`, `sniff`, `resolve`)
  - Clean-room `.srs` binary rule-set decoder (v1–v4 header, zlib body, succinct domain trie `0x02`, binary IPSet `0x05`/`0x06`, logical rules) for both `type: "local", format: "binary"` and `type: "remote", format: "binary" | "source"` (offline validation in `check`; runtime fetch, authenticated loopback `download_detour`, atomic cache under `<directory>/cache/rule-sets/`, and live `Control::rule_provider_update` in `run`).
  - Clash REST API (`experimental.clash_api`), SIGHUP hot-reload, SIGTERM/SIGINT graceful shutdown.

## Release Binaries

| Binary | Target Triple | Linkage | Allocator |
|---|---|---|---|
| `sing-box-v0.2.2-linux-amd64-glibc` | `x86_64-unknown-linux-gnu` | Dynamic glibc | System |
| `sing-box-v0.2.2-linux-amd64-musl` | `x86_64-unknown-linux-musl` | Fully static (`INTERP=0`, `NEEDED=0`) | `jemalloc` |
| `sing-box-v0.2.2-linux-arm64-glibc` | `aarch64-unknown-linux-gnu` | Dynamic glibc | System |
| `sing-box-v0.2.2-linux-arm64-musl` | `aarch64-unknown-linux-musl` | Fully static (`INTERP=0`, `NEEDED=0`) | `jemalloc` (`LG_PAGE=12`) |

## Usage

```bash
# Check configuration (strictly offline)
./sing-box check -c examples/minimal-direct.json
./sing-box check -c examples/server-inbounds-v02.json --json
./sing-box check -c examples/outbounds-v02-all.json --json
./sing-box check -c examples/openvpn.json --json

# Format JSON canonically (secrets are preserved in place by design:
# format only re-indents, it never redacts or moves credential material)
./sing-box format -c config.json
./sing-box format -w -c config.json

# Run foreground proxy core
./sing-box run -c examples/minimal-direct.json -D /tmp/singbox-home

# Version & build tags
./sing-box version
```

## OpenVPN Outbound (`type: "openvpn"`, v0.2.2)

Clean-room sing-box-style JSON for the Concord engine's OpenVPN client (no upstream Go
`sing-box` OpenVPN outbound exists to mirror). Required: `server`, `server_port`,
`ca`/`ca_path`, and either `certificate`+`key` (each also as `certificate_path`/`key_path`)
or `username` (with optional `password`; each at most 256 bytes). `ca`/`ca_path` must
contain exactly one `CERTIFICATE` PEM block (single dedicated CA per outbound;
multi-root bundles are refused). Inline text and its `_path` form are mutually
exclusive; `_path` files are read and inlined at `check` time. Relative `_path`
values resolve against the `-D` working directory (default: current directory, not
the config file's directory) and are confined to it — `..` traversal and symlink
escapes are rejected (the same relative confinement applies to TLS
`certificate_path`). Absolute `_path` values are an explicit choice visible in the
config text (the upstream sing-box/mihomo convention, e.g. `/etc/ssl/...`); when one
resolves outside `-D`, `check`/`run` print a notice. Threat model: the config author
is trusted for material they could equally inline, but a downloaded/third-party
config must not silently read outside `-D` via a relative path, and any absolute
read is non-silent; file contents are only inlined into the engine config and never
echoed in diagnostics. mihomo aliases (`port`, `cert`) are **not**
accepted — this frontend uses `server_port`/`certificate` everywhere, so they fail as
`unknown_field`.

Optional: `proto` (`"udp"` default | `"tcp"`), `cipher` / `data_ciphers` (array, or
`:`-joined) / `data_ciphers_fallback` (`AES-128/192/256-GCM`, `AES-128/192/256-CBC`,
`CHACHA20-POLY1305`; `AES-CBC` normalizes to `AES-128-CBC`), `auth` (`SHA1` with a legacy notice,
`SHA256` default, `SHA384`, `SHA512`; `MD5` is refused), `tls_auth`/`tls_auth_path` + `key_direction`
(`0`|`1`, only with `tls_auth`), `tls_crypt`/`tls_crypt_path`,
`tls_crypt_v2`/`tls_crypt_v2_path` (the three wrap modes are mutually exclusive),
`comp_lzo` (bool; refused with a CBC policy, notice with AEAD), `ping` /
`ping_restart` / `tran_window` / `handshake_timeout`
(seconds or duration string), `mtu` (`1280..=65495`, engine default 1500; out of
range is rejected, never silently clamped), `remote_dns_resolve` + `dns` (IP literals
only, bare IPv6 accepted, duplicates refused, at most 8), `peer_info`
(string map; reserved `IV_PROTO`/`IV_CIPHERS`/`IV_LZO`/`IV_VER` refused, array values
joined with `", "`), `congestion_controller` (`cubic`|`reno`|`bbr`; the engine's
`bbr3` fallback-to-cubic is intentionally not exposed), plus the common dialer
fields (`detour`, `bind_interface`, `routing_mark`, `tcp_fast_open`, `tcp_multi_path`,
`domain_strategy`, `domain_resolver`). `multiplex` and `network` are rejected
(`proto` selects the transport). Full example: `examples/openvpn.json` (throwaway
example CA/static key — replace with your server's).

Fail-closed defaults: with no `cipher`/`data_ciphers`, an explicit AEAD policy
(`AES-256-GCM` + `AES-128-GCM`/`CHACHA20-POLY1305`) is emitted so a server-pushed
cipher cannot downgrade to CBC; CBC is accepted only when explicitly configured
(with a `check` notice), a CBC or out-of-policy `data_ciphers_fallback` is
refused, and an explicitly empty `data_ciphers` is rejected rather than silently
defaulted. `remote_dns_resolve: true` requires a non-empty IP-literal `dns` list
(and vice versa), so names never silently leak to the host resolver; with remote
DNS off, `check` prints a notice. If `route.final` is omitted and the first
outbound is `direct` beside an `openvpn` outbound, `check`/`run` print a notice
that traffic defaults to direct and bypasses the tunnel. All frontend notices are
non-silent: `check` prints them to stderr (exit code unchanged), `check --json`
carries them in a `warnings` array (alias `notices`), and `run` prints them at
startup and on reload. Server certificates are verified against the single
configured `ca` only, with **no hostname binding or revocation on any chain** —
pre-v3 (v1/v2, e.g. vpngate) certificates go through the engine's CA-only manual
verifier, and all-v3 chains also ignore hostname mismatch — so pin a dedicated CA
per outbound (exactly one certificate, enforced). `_path` files must be regular
files ≤ 1 MiB. Real-server acceptance (OpenVPN 2.6.19, v3/v1 cert auth,
username/password, wrong-CA and tunnel-down fail-closed, remote DNS over the
tunnel) is recorded in `reports-v022/REPORT.md` with the fixture in
`reports-v022/acceptance/`.

## License & Provenance

- Frontend (`crates/singbox-config`, `bins/sing-box`, clean-room `.srs` codec): clean-room Rust implementation. Zero code copied from upstream Go `sing-box`, `sing-box-extended`, `tachyon-core`, or `xray-rust`.
- Linked engine (`concord-*`): licensed under `GPL-3.0-or-later`; release binaries and release archives inherit `GPL-3.0-or-later` and bundle the full GPLv3 `LICENSE`.
- Full technical specification: see `SPEC.md`.

## UNVERIFIED (v0.2.2)

The following scope is NOT verified by host-only unit and loopback smoke tests and remains explicitly **`UNVERIFIED`**:

1. **Cross-implementation wire interoperability**: Live wire interop between `singbox-rust` (client outbounds and server inbounds) and external upstream Go `sing-box` 1.12 / `sing-box-extended`, Xray-core, Caddy/NaiveProxy, Hysteria2, TUIC, Mieru, Snell, ShadowTLS, Cloudflare WARP MASQUE, OpenVPN servers, and WireGuard peers over the internet. (Host loopback tests verify Concord-client <-> Concord-server for VMess-WS, AnyTLS, and VLESS-XHTTP, not third-party implementations.)
2. **Hysteria2 / QUIC live UDP loopback datagram transfer**: Hysteria2 server listener binding and config/build validation were verified, but live UDP datagram transfer in the build container is blocked by the sandbox (`sendto` on `SOCK_DGRAM` `127.0.0.1` returns `EPERM: Operation not permitted`), so Hysteria2 live data transfer remains unverified in this environment.
3. **Third-party precompiled `.srs` corpora**: Decoding arbitrary externally published `.srs` binaries (e.g., `SagerNet/sing-geosite`, `MetaCubeX/meta-rules-dat`) was not tested against live downloaded upstream corpora; only clean-room generated `.srs` v1/v2/v3 fixtures were tested.
4. **Tailscale (`endpoints[]` `type: "tailscale"`)**: Live tailnet connectivity is unverified and intentionally gated with `engine_unsupported` because `libconcord_tsnet.so` (Go tsnet runtime) is not built or bundled (and static musl cannot `dlopen` it).
5. **Physical router TUN / TProxy / Redirect / FakeIP & real MT3000 config**: Live kernel packet capture and deployment on OpenWrt ARM64 hardware (GL-MT3000 / NanoPi R4S) with the real unredacted production config were not executed.
6. **Native ARM64 execution**: `sing-box-v0.2.2-linux-arm64-{glibc,musl}` were cross-compiled and ELF/linkage-verified, not executed on native `aarch64` hardware.
7. **OpenVPN pushed options & remaining wire modes**: Acceptance against a real
   OpenVPN 2.6.19 server (TCP proto; v3/v1 cert auth, username/password, wrong-CA
   and tunnel-down fail-closed with no direct/DNS leak, pushed `dhcp-option DNS` +
   `route` with client-configured remote DNS) is proven — see
   `reports-v022/REPORT.md` and `reports-v022/acceptance/`. Still **`UNVERIFIED`**:
   `proto udp` wire interop (sandbox seccomp blocks UDP `sendto`), SOCKS
   UDP-associate reply delivery, `tls-crypt`/`tls-crypt-v2`, CBC ciphers,
   `comp_lzo` interop, IPv6 tunnel, pushed `redirect-gateway`/`block-ipv6`/
   `auth-token` handling against a real server (engine parses/logs pushed
   routes/DNS/redirect but does not apply them to the host; client-configured
   `dns` is authoritative), real vpngate/public servers, and long-running
   rekey/keepalive behaviour.
8. **Long-running soak / RSS & binary size**: 24h–72h memory/connection soak testing was not run; binaries remain ~34–42 MiB due to the full Concord engine. Non-REALITY uTLS uses BoringSSL approximation; `dns.disable_cache: true` is rejected explicitly.

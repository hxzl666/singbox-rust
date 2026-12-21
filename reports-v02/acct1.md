# `acct1` Spec Author Report — `singbox-rust` v0.2

- **Role**: Spec Author (`acct1`)
- **Date**: 2026-12-17
- **Deliverable**: [`SPEC.md`](../SPEC.md) (updated to `v0.2.0`)
- **Code written**: None (spec-only phase, per instructions)
- **Concord read-only rule**: Strictly respected (zero edits to `~/workspace/concord-openclash/src/concord`)

---

## 1. Empirical Concord Engine Audit Summary

Before updating `SPEC.md` to v0.2, I audited Concord's config parsers and runtime builders in `~/workspace/concord-openclash/src/concord/crates/` so every single v0.2 field mapping and error boundary is grounded in verified engine code:

### 1.1 Server Inbounds (`crates/config/src/listener/` & `crates/proxy/src/server/`)
- **All 10 requested server inbound protocols are genuinely implemented and served** in `crates/proxy/src/server/mod.rs:163-266` (`concord-proxy` with `features = ["server"]`):
  - `anytls` (`listener/parse.rs:768-783`, `proxy/src/server/anytls.rs`): `users` map (`name -> password`), `padding-scheme` (newline-separated string validated by `ServerPadding::new`), TCP TLS/ECH or `shadow-tls`.
  - `hysteria2` (`listener/parse/quic.rs:66-149`, `proxy/src/server/hysteria2/mod.rs`): `users` map, `up`/`down` Mbps strings, `ignore-client-bandwidth`, `obfs` (`salamander` / `gecko`) + `obfs-password`, `masquerade` (`file://` or `http(s)://` only — `Masquerade` enum has no inline string variant), QUIC TLS (`alpn` supported; `ech-key` explicitly refused on QUIC at `quic.rs:32-35`).
  - `vmess` (`listener/parse.rs:658-691`, `proxy/src/server/vmess.rs`): `users` (`[{ username, uuid, alterId }]`), **AEAD-only** (`vmess.rs:1`, so `alterId > 0` MUST be rejected with `engine_unsupported`), TCP TLS/ECH/REALITY/`shadow-tls`, `ws-path`, `grpc-service-name`, `mux-option`.
  - `vless` (`listener/parse.rs:693-724`): `users` (`[{ username, uuid, flow }]`), `decryption` (ML-KEM-768 / Xray decryption), `allow-insecure` (permits plain reverse-proxy VLESS), `ws-path`, `grpc-service-name`, `xhttp-config` (`listener/parse/xhttp.rs`), TLS/ECH/REALITY/`shadow-tls`, `mux-option`.
  - `trojan` (`listener/parse.rs:726-765`): `users` (`[{ username, password }]`), `ws-path`, `grpc-service-name`, TLS/ECH/REALITY/`shadow-tls`, `mux-option` (no HTTP fallback target -> reject `fallback*`).
  - `shadowsocks` (`listener/parse.rs:619-656`): `cipher`, `password`, `users` map (multi-user / SS-2022), `udp`, `simple-obfs`, `shadow-tls`, `mux-option`.
  - `tuic` (`listener/parse/quic.rs:37-63`, `proxy/src/server/tuic.rs`): `users` map (`uuid -> password`), `alpn`, `congestion-controller`, `max-idle-time` (ms), `authentication-timeout` (ms), `max-udp-relay-packet-size`, `mux-option`, native 0-RTT (`tuic.rs:77`), no `ech-key`.
  - `shadowtls` (`listener/parse/shadow_tls.rs`): Implemented in Concord as a front security wrapper (`shadow-tls: { enable, version: 1..=3, password, users, handshake, handshake-for-server-name, strict-mode, wildcard-sni }`) on `shadowsocks`, `snell`, `vmess`, `vless`, `trojan`, and `anytls`. `SPEC.md` §5.4.4 specifies deterministic **detour-folding** from sing-box's `shadowtls` inbound (`detour: "<target_tag>"`) onto the target listener, failing closed with `engine_unsupported`/`conflict` when targeting an incompatible or TLS-already-enabled listener.
  - `mieru` (`listener/parse/mieru.rs`): `transport` (`TCP`/`UDP`), `users` map, `traffic-pattern`, `user-hint-is-mandatory`, `tcp-idle-timeout` (`0` or `>= 60`).
  - `snell` (`listener/parse/snell.rs`): `psk`, `version` (`1..=6`, default `4`), `mode` (v6 only), `udp`, `obfs-opts` (`http`/`tls`, disallowed on v6), `shadow-tls`.
- **Critical `certs.rs` finding (`crates/proxy/src/server/certs.rs:151-220`)**: Concord's `HomeDir::confine_profile_file_read` blocks certificate file paths outside `-D` (such as `/etc/sing-box/cert.pem` or `/etc/letsencrypt/...`), while `certs.rs:205` accepts inline PEM directly. `SPEC.md` §5.4.3 instructs `singbox-config` to read `certificate_path`/`key_path`/`ech.key_path` (resolved relative to `-D` or absolute) during validation and emit **inline PEM** into Concord's fields.
- **Critical server transport finding (`crates/transport/src/server.rs:61-150, 295`)**: Concord's `HttpCarriers` serves `ws` (including native `Sec-WebSocket-Protocol` early data), `grpc`, and `xhttp` (`vless` only). Server-side `http`, `httpupgrade`, and custom WS inbound `headers` matching are NOT supported and MUST fail closed with `engine_unsupported`.
- **Dry-run server gate**: `concord_proxy::server::build` is `pub` (`crates/proxy/src/server/mod.rs:163`), so `sing-box check` can dry-run build EVERY server listener (catching bad PEMs, bad AnyTLS `padding_scheme`, bad VLESS decryption, etc.) AND convert `profile.inbounds.skipped` into hard errors.

### 1.2 New Outbounds & `endpoints[]` (`crates/config/src/proxy/` & `crates/config/src/mesh.rs`)
- **`anytls`**: `ProxyKind::AnyTls` (`proxy/parse.rs:446-467`).
- **`naive`**: Pure-Rust H2/H3 NaiveProxy client (`crates/proxy/src/naive/`, `proxy/parse/naive.rs:1-53`). Supports `quic`, `quic-congestion-control` (`""`/`bbr`/`cubic`/`reno`; `bbr2` quarantined -> explicit `engine_unsupported`), `insecure-concurrency`, `headers`, `udp-over-tcp`, `stream-receive-window`, `quic-session-receive-window`, `sni`, `skip-cert-verify`, `ech-opts`. Rejects `reality-opts`, `certificate`, `private-key`, `alpn`, `client-fingerprint`.
- **`shadowtls`**: Folded via `detour` onto Concord `ss` (`plugin: shadow-tls`), `snell` (`obfs-opts.mode: shadow-tls`), and `vmess`/`vless`/`trojan`/`anytls` (`shadow-tls-opts` on `TlsOpts`, verified in `crates/proxy/src/link.rs:109-178`). Direct/unfoldable references fail closed with `engine_unsupported`.
- **`mieru`**: `ProxyKind::Mieru` (`proxy/parse.rs:579-594`, `proxy/src/mieru/mod.rs:295-353`).
- **`snell`**: `ProxyKind::Snell` (`proxy/parse.rs:542-577`, `proxy/src/snell/mod.rs:129-253`; v1/v2 disallow UDP; v6 supports `mode`/`userkey` and disallows `http`/`tls` obfs).
- **`masque`**: Pure-Rust Cloudflare WARP / RFC 9484 MASQUE client (`crates/proxy/src/masque/config.rs`, `proxy/parse/masque.rs`).
- **`endpoints[]` `tailscale`**: Concord maps Tailscale to `mesh.tailscale` + built-in `TAILSCALE` outbound (`crates/config/src/mesh.rs`), backed by `crates/tsnet/src/lib.rs` which `dlopen`s Go-built `libconcord_tsnet.so`. Static musl builds cannot `dlopen` it, and builds without Go do not produce it. `SPEC.md` §5.5.4 specifies full schema/translation support PLUS a mandatory fail-closed `engine_unsupported` gate at `$.endpoints[i]` whenever `libconcord_tsnet.so` is unavailable (never silent).

### 1.3 Routing, DNS & `.srs` (`crates/config/src/{dns,rule,provider}.rs`, `crates/dns/src/client.rs`, `crates/rules/src/`)
- **`route.default_domain_resolver` & per-outbound `domain_resolver`**:
  - Audited `crates/dns/src/client.rs:171-250`: Concord DNS upstream fragments natively support `#ecs=<cidr>`, `#disable-ipv4=true`, and `#disable-ipv6=true`!
  - Audited `crates/config/src/dns.rs:480-500, 695-715`: `default_domain_resolver` maps to `dns.proxy-server-nameserver` + `dns.direct-nameserver` (and `default-nameserver` if pure-IP/system), and per-outbound `domain_resolver` maps to `dns.proxy-server-nameserver-policy["<server>"]`.
- **`ip_version` (`4`/`6`) & 1.12 route matchers**:
  - `ip_version: 4` -> `IP-CIDR,0.0.0.0/0`; `ip_version: 6` -> `IP-CIDR6,::/0` (without `no-resolve`, matching sing-box DNS-resolving IP rule semantics in `crates/rules/src/eval.rs:349-351`).
  - `ip_is_private` / `source_ip_is_private` -> built-in MMDB-free `GEOIP,LAN` / `SRC-GEOIP,LAN` (verified in `crates/rules/src/compile.rs:434-435`).
  - `rule_set_ip_cidr_match_source` -> `RULE-SET,<tag>,src` (`crates/rules/src/eval.rs:404-410`).
  - `auth_user` -> `IN-USER,<v>`, `process_path_regex` -> `PROCESS-PATH-REGEX,<v>`, `source_port_range` -> `SRC-PORT,<start>-<end>`, `type: "logical"` (`and`/`or`) -> `AND`/`OR`.
  - Empty / action-only rules (`{"action": "reject"}`, `{"action": "route", "outbound": "..."}`, `{"action": "hijack-dns"}`, `{"action": "sniff"}`, `{"action": "resolve"}`) handled per sing-box match-all / non-terminal semantics.
- **`.srs` binary rule-sets & remote sync**:
  - `flate2`, `hyper`, `http`, and `rustls` are already present in `~/workspace/singbox-rust/Cargo.lock` (100% offline-buildable!).
  - Concord `Control::rule_provider_update(&name)` (`crates/api/src/control/provider.rs:74`) allows `bins/sing-box` to fetch remote `.srs`/`source` URLs on `update_interval`, decode via clean-room `singbox-config::srs`, atomically write `<directory>/cache/rule-sets/<sanitized-tag>.txt`, and hot-reload the live Concord `type: file` rule-provider without restarting the engine.
  - Non-direct `download_detour` routes through an internal loopback authenticated Concord HTTP listener with `proxy: "<download_detour>"` (never silently falls back to direct!).

### 1.4 Closure of v0.1 Verification Findings (`reports/VERIFY.md` & `reports/HERMES.md`)
`SPEC.md` §4.2 and §8.1 (`T1`) incorporate explicit requirements and regression tests closing all 5 open v0.1 findings:
- `F1 / P2-1`: `tls.enabled: false` + `ech`/`utls`/`insecure`/`server_name`/`alpn`/`cert` -> `conflict`.
- `F2 / P2-2`: Shadowsocks `v2ray-plugin` `plugin_opts` strict key allowlist -> `unsupported_value` on unknown keys.
- `F3 / P2-3`: Per-action `route.rules[]` field validation (`action: "sniff"` rejects `outbound`/domain/IP matchers; `action: "route"` rejects `method`/sniff fields; etc.).
- `F4 / P2-4`: `dns.servers[].detour` on `local`/`fakeip`/`rcode://` -> `conflict`; empty `dns.rules[]` never silently dropped.
- `F7 / P3-3`: WireGuard multi-CIDR per family -> `engine_unsupported`; simultaneous `peers[]` + top-level peer fields -> `conflict`.
- `P3-2` & `P3-4`: Release tarball directories normalized to `0755`, and `[profile.release]` `lto = "thin"` documented directly in `SPEC.md` §2.2.

---

## 2. Handoff Notes for `acct2` (Builder) & `acct3` (Verifier)

1. **Before editing any file**, capture `git -C ~/workspace/concord-openclash/src/concord diff | sha256sum` and `status --short` in `reports-v02/REPORT.md` so `acct3` can independently prove zero Concord edits during v0.2!
2. **Offline builds**: `flate2`, `hyper`, `http`, `rustls`, and `concord-tsnet` are already in the workspace/Concord dependency graph; keep `cargo test --offline` and `cargo build --offline` green.
3. **Clean-room `.srs` discipline**: Write `crates/singbox-config/src/srs.rs` purely from `SPEC.md` §5.8.2 (public `.srs` wire format). Do NOT reference or copy any Go source code.
4. **Loopback serve tests (`T9a`–`T9c`, `T10a`–`T10b`)**: Test both `amd64-glibc` and `amd64-musl` release binaries live on loopback (VMess-WS, Hysteria2 with `salamander` obfs, AnyTLS with `padding_scheme`, local `.srs`, and remote `.srs` over local HTTP).
5. **Honest `UNVERIFIED` labeling**: Update `README.md` (and bundle `LICENSE` + updated `README.md` + `SPEC.md` in `singbox-rust-v0.2.0-linux-release.tar.gz`) with all 6 `UNVERIFIED` items from `SPEC.md` §8.4 — specifically distinguishing Concord-to-Concord loopback tests (`T9`) from unverified third-party Go `sing-box` / Xray interop and external `.srs` corpora.

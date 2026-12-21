# `singbox-rust` v0.2 Technical Specification

- **Project**: `singbox-rust` (binary: `sing-box`)
- **Version**: `0.2.0` (v0.2 Production Compatibility Release)
- **Author**: `acct1` (Spec Author)
- **Date**: 2026-12-17
- **Workspace**: `~/workspace/singbox-rust/`
- **Engine Asset**: `~/workspace/concord-openclash/src/concord` (read-only Concord engine, `GPL-3.0-or-later`)

---

## 1. Purpose, v0.2 Goals & Clean-Room Provenance

### 1.1 Background & v0.2 Goal
`singbox-rust` v0.1.0 delivered a clean-room `sing-box` JSON frontend (`crates/singbox-config` + `bins/sing-box`) backed by the Concord Rust proxy engine, passing all 22 unit/integration tests and local SOCKS/HTTP/Mixed + Clash API smoke tests. When tested against a real GL-MT3000 production Go `sing-box` 1.12.17 configuration (96 outbounds + server inbounds), v0.1 failed `check` on:
1. Server-side protocol inbounds (`anytls`, `hysteria2`, `vmess` over WebSocket).
2. `route.default_domain_resolver` (sing-box 1.12 global resolver).
3. `route.rules[]` `ip_version` (`4`/`6`) matcher and empty action-only rules (e.g., `{"action": "reject"}` match-all).

**v0.2 Goal**: Make production Go `sing-box` 1.12.x client + server configurations pass `sing-box check` and serve end-to-end on the Concord engine by adding:
1. **10 server protocol inbounds** (`anytls`, `hysteria2`, `vmess`, `vless`, `trojan`, `shadowsocks`, `tuic`, `shadowtls` via detour folding, `mieru`, `snell`), all backed by Concord's existing `crates/proxy/src/server/` implementations.
2. **6 new outbound types + `endpoints[]` support** (`anytls`, `naive`, `shadowtls` via detour folding, `mieru`, `snell`, `masque`, plus `endpoints[]` for `wireguard` and `tailscale` with an explicit non-silent runtime availability gate for `concord-tsnet`).
3. **`sing-box` 1.12 routing & DNS upgrades**: `route.default_domain_resolver` (string or object), per-outbound `domain_resolver`, `ip_version` (`4`/`6`), match-all action-only rules (`reject`, `route`, `sniff`, `hijack-dns`, `resolve`), `ip_is_private` / `source_ip_is_private`, `rule_set_ip_cidr_match_source`, `auth_user`, `source_port_range`, `process_path_regex`, `route.find_process`, and `type: "logical"` (`and`/`or`) rules.
4. **Clean-room `.srs` binary rule-set support**: local (`type: "local", format: "binary"`) and remote (`type: "remote", format: "binary" | "source"` with `download_detour` and `update_interval`), parsed clean-room from public `.srs` wire format documentation and translated into Concord rule providers.
5. **Security & correctness hardening**: close all open P2/P3 silent-ignore findings from v0.1 verification (`reports/VERIFY.md` & `reports/HERMES.md`).

### 1.2 Architectural Strategy
`singbox-rust` keeps the v0.1 zero-engine-fork architecture:
1. Parse strict RFC 8259 JSON with key-order preservation (`serde_json` `preserve_order`).
2. Validate every object via key-tracking `ObjectCursor` (zero silent ignore, full JSONPath diagnostics), resolve cross-references, fold `shadowtls` inbound/outbound detours, load local PEM/rule-set/`.srs` assets, and enforce all conflict/security invariants.
3. Deterministically translate into Concord `RawConfig` + canonical YAML (`concord_config::raw_to_yaml`).
4. Run the **Engine Dry-Run Gate** in **both** `check` and `run`:
   - `concord_config::load_raw` (`Capabilities::full()`, `Platform::TARGET`)
   - Zero-quarantine gate (`!profile.quarantined.is_empty()` -> hard error)
   - Zero-skipped-listener gate (`!profile.inbounds.skipped.is_empty()` -> hard error)
   - Zero-warning gate (any `Level::Warning` notice -> hard error)
   - `concord_proxy::build_outbound` dry-run for every translated `ProxyDef`
   - `concord_proxy::server::build` dry-run for every translated server `ListenerDef` (with `concord-proxy` `features = ["server"]`)
   - `concord_tsnet` availability gate when `mesh.tailscale` is enabled (hard error if `libconcord_tsnet.so` is unavailable)
5. At runtime (`run`), drive `concord_engine::Engine`, `concord_api::Control`, `concord_controller::serve`, and the v0.2 background remote rule-set sync task.

### 1.3 Clean-Room & Licensing Boundaries
- **Clean-room rule**: Zero source code, schema structs, or test vectors may be copied from `tachyon-core`, `sing-box-extended`, `xray-rust`, or upstream Go `sing-box` (including `common/srs/` or `sing/common/domain/`). All config parsing, validation, translation, and `.srs` binary decoding/encoding in `~/workspace/singbox-rust/` MUST be written clean-room solely from public `sing-box` documentation, public Xray/XHTTP specs, and this specification.
- **License disclosure**: Concord is licensed under `GPL-3.0-or-later`. Release binaries and release tarballs inherit `GPL-3.0-or-later` obligations and MUST bundle the full `LICENSE` (GPLv3 text, 35,149 bytes) at repository root and inside the release archive.
- **Concord read-only rule**: `~/workspace/concord-openclash/src/concord` MUST NOT be modified during v0.2 implementation. Record `git -C ~/workspace/concord-openclash/src/concord status --short` and diff hash before and after implementation in `reports-v02/acct2.md` to make read-only compliance independently auditable.

---

## 2. Workspace Layout & Integration Architecture

### 2.1 Repository Layout (`~/workspace/singbox-rust/`)
```text
~/workspace/singbox-rust/
├── SPEC.md                        # This v0.2 specification
├── LICENSE                        # Full GNU GPL v3 text (bundled in release tarball)
├── README.md                      # User docs + explicit v0.2 UNVERIFIED scope
├── Cargo.toml                     # Standalone Rust workspace (version = "0.2.0", edition 2024, resolver 3)
├── rust-toolchain.toml            # Pins channel = "1.100" / "1.100.0" (matching Concord)
├── .cargo/config.toml             # AWS_LC_SYS_NO_JITTER_ENTROPY = "1" and target linkers
├── crates/
│   └── singbox-config/            # Clean-room JSON parser, PathCursor validator,
│       ├── Cargo.toml             # .srs clean-room codec, Concord translator, JSON formatter
│       └── src/
│           ├── srs.rs             # NEW v0.2: Clean-room .srs binary decoder (+ test encoder)
│           └── ...
├── bins/
│   └── sing-box/                  # CLI binary (run, check, version, format) + Concord driver
│       ├── Cargo.toml             # + remote rule-set fetcher/updater
│       └── src/
├── examples/                      # Valid example configs (incl. prod-shape & server inbound examples)
├── scripts/                       # build-matrix.sh, smoke-test.sh (extended for v0.2 loopback serve tests)
├── package/                       # 4 release binaries (v0.2.0) + SHA256SUMS + release tarball
└── reports-v02/                   # v0.2 worker & verification reports (acct1.md, REPORT.md, VERIFY.md, HERMES.md)
```

### 2.2 Cargo Integration With Concord
1. Bump `[workspace.package]` `version = "0.2.0"`.
2. In `crates/singbox-config/Cargo.toml`:
   - Enable `concord-proxy = { workspace = true, features = ["server"] }` so `sing-box check` can dry-run `concord_proxy::server::build` on every translated server listener!
   - Add `concord-tsnet = { path = "../concord-openclash/src/concord/crates/tsnet" }` (or expose availability check cleanly) so `check` and `run` fail closed when `endpoints[]` `type: "tailscale"` is configured without a loadable `libconcord_tsnet.so`.
   - Add `flate2` (already in `Cargo.lock`, offline-available!) for `.srs` zlib decompression/compression, plus `hex` / `ipnet` (or pure-Rust CIDR math, zero new crates from the network).
3. In `bins/sing-box/Cargo.toml`:
   - Use already-locked HTTP/TLS crates (`hyper`, `http`, `http-body-util`, `tokio-rustls` / `rustls`, `concord-tls` or `concord-download`) for remote rule-set fetching — keep builds 100% `--offline` compatible with existing `Cargo.lock` where possible, or document any added offline crate clearly.
4. Keep `[patch.crates-io]`, `[profile.release]` (`opt-level = "z"`, `codegen-units = 1`, `strip = true`, per-crate `opt-level = 3`), and musl `jemalloc` (`_rjem_malloc_conf = "narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false"`, `LG_PAGE=12` on `arm64-musl`).
   - **LTO policy note (resolving v0.1 `P3-4`)**: `[profile.release]` uses `lto = "thin"` (matching the 7.8 GiB VM build envelope verified in v0.1 while keeping `opt-level = "z"`, `codegen-units = 1`, `strip = true`, and hot-path `opt-level = 3` intact), so `Cargo.toml` and build flags match with zero undocumented overrides.

### 2.3 Translation & Execution Pipeline
```text
config.json (UTF-8, RFC 8259)
  │
  ▼  1. Parse into ordered serde_json::Value (preserve_order)
  │
  ▼  2. Strict ObjectCursor Validation + Normalization (singbox-config)
  │     - Key-tracking ObjectCursor on every JSON object; unconsumed key => error with JSONPath
  │     - Load & validate local PEM cert/key/ECH files (relative to -D, or absolute) -> inline PEM
  │     - Load & decode local JSON source and local .srs binary rule-sets (bounded size)
  │     - Validate remote rule-sets (URL, format, download_detour, update_interval; offline in check)
  │     - Fold shadowtls inbounds onto target server listeners; fold shadowtls outbounds onto inner outbounds
  │     - Validate all cross-references (outbounds, endpoints, groups, cycles, DNS servers, rule_sets, inbounds)
  │     - Enforce all v0.1 + v0.2 zero-silent-ignore security invariants
  │
  ▼  3. Translate to Concord RawConfig + canonical YAML (concord_config::raw_to_yaml)
  │     + RemoteRuleSetSpec[] metadata for runtime sync
  │
  ▼  4. Engine Dry-Run Gate (runs in BOTH `check` and `run`)
  │     - concord_config::parse_raw_str + load_raw(Capabilities::full(), Platform::TARGET)
  │     - Reject if !profile.quarantined.is_empty()
  │     - Reject if !profile.inbounds.skipped.is_empty()
  │     - Reject if profile.warnings() contains any Level::Warning notice
  │     - Dry-run concord_proxy::build_outbound for every ProxyDef
  │     - Dry-run concord_proxy::server::build for every protocol server ListenerDef
  │     - If profile.mesh.tailscale.is_some(): verify tsnet library availability (fail closed if unavailable)
  │
  ▼  5. Runtime (`run` only)
        - Ensure <directory>/cache/rule-sets/ exists; seed cached or empty placeholder files for remote rule-sets
        - Initialize concord_engine::Engine + concord_api::Control + concord_controller::serve
        - Apply translated YAML via Control::reload_profile_as(Origin::Host, Reload::Text(yaml))
        - Start background remote rule-set fetcher/updater task (fetches, parses .srs/source, writes cache, calls Control::rule_provider_update)
        - Serve until SIGINT/SIGTERM; on SIGHUP re-run steps 1-4, restart remote sync task, and hot-reload
```

---

## 3. CLI Specification

Binary name: **`sing-box`**

### 3.1 Global & Safety Rules
- **Setuid guard**: If `concord_platform::is_setuid_elevated()` is `true`, exit immediately with status `1` and an error message on stderr.
- **Exit codes**: `0` on success; `1` on CLI, I/O, syntax, validation, translation, or startup failure.
- **Secret hygiene**: Diagnostics and logs MUST NEVER echo raw secret values (`password`, `uuid`, `psk`, `userkey`, `private_key`, `pre_shared_key`, `auth_key`, `secret`, `token`, PEM private keys, or full `encryption`/`decryption` keys).

### 3.2 Subcommands
- `sing-box run [-c <FILE>] [-D <DIR>] [--memory-watchdog] [--memory-limit <B>] [--memory-safety-margin <B>] [--memory-report-only]`
  - Unchanged CLI surface from v0.1; adds runtime remote rule-set fetch/refresh lifecycle (cancelled cleanly on `SIGHUP` reload and `SIGINT`/`SIGTERM` shutdown).
- `sing-box check [-c <FILE>] [-D <DIR>] [--json]`
  - Strictly offline (performs ZERO outbound network connections, even when `type: "remote"` rule-sets are configured).
  - Executes full pipeline steps 1–4 including `build_outbound`, `server::build`, local `.srs` parsing, local PEM file validation, and `tsnet` availability gating.
- `sing-box format [-c <FILE>] [-w] [--check]`
  - Unchanged from v0.1 (2-space indent, preserved key order, single trailing `\n`).
- `sing-box version` (`-V`, `--version`):
  ```text
  sing-box version 0.2.0-rust

  Environment: rust <rustc-version> linux/<arch> (<target-triple>, <libc>, <allocator>)
  Engine: concord <concord-version>
  Tags: with_utls,with_reality,with_xhttp,with_vless_encryption,with_clash_api,with_tun,with_wireguard,with_hysteria2,with_tuic,with_mux,with_anytls,with_naive,with_shadowtls,with_mieru,with_snell,with_masque,with_srs,with_server_inbounds
  ```
  (Note: Do NOT emit `with_tailscale` in `Tags` unless `libconcord_tsnet.so` is actually bundled/enabled!)

---

## 4. Strict Error Policy & v0.1 Hardening Closure

### 4.1 Diagnostic Contract
Unchanged from v0.1: every error reports `{ path, code, message }` where `path` is canonical JSONPath starting at `$` and `code` is one of:
- `syntax_error`
- `unknown_field`
- `unsupported_field`
- `unsupported_value`
- `missing_required_field`
- `invalid_value`
- `conflict`
- `engine_unsupported`

Text format: `[ERROR] <code> at <path>: <message>`
JSON format (`check --json`): `{"ok": false, "errors": [{"path": "...", "code": "...", "message": "..."}]}`

### 4.2 Zero-Silent-Ignore Invariant & Mandatory v0.1 Hardening Fixes
Every JSON object MUST be parsed through `ObjectCursor`; unconsumed keys always fail closed. In addition to all v0.1 security invariants, v0.2 MUST close all 5 findings from `reports/VERIFY.md` / `reports/HERMES.md`:
1. **`tls.enabled: false` conflict (`VERIFY.md` F1 / `HERMES.md` P2-1)**: When `tls.enabled` is `false` (or omitted on an outbound/inbound where TLS defaults to `false`), setting ANY TLS-dependent option (`tls.utls.enabled: true`, `tls.ech.enabled: true`, `tls.reality.enabled: true`, `tls.insecure: true`, non-empty `tls.server_name`, non-empty `tls.alpn`, non-empty `tls.certificate`/`certificate_path`/`key`/`key_path`) MUST emit `conflict` at `$.outbounds[i].tls.<field>` (or `$.inbounds[i].tls.<field>`). Never emit `tls: false` alongside TLS options.
2. **Shadowsocks `v2ray-plugin` `plugin_opts` allowlist (`VERIFY.md` F2 / `HERMES.md` P2-2)**: Only allow Concord's audited `V2rayPlugin` keys (`mode`, `host`, `path`, `tls`, `mux`, `skip-cert-verify`, `fingerprint`, `certificate`, `private-key`, `name-cert-verify`, `v2ray-http-upgrade`, `v2ray-http-upgrade-fast-open`, `headers`, `ech-opts`, plus sing-box/v2ray-plugin `loglevel` rejected as `unsupported_value`). Any unknown `k=v` key in `plugin_opts` MUST return `unsupported_value` at `$.outbounds[i].plugin_opts`.
3. **Per-action `route.rules[]` field discipline (`VERIFY.md` F3 / `HERMES.md` P2-3)**:
   - On `action: "sniff"`: forbid `outbound`, `method`, `no_drop`, and all non-inbound matchers (`domain`, `domain_suffix`, `domain_keyword`, `domain_regex`, `ip_cidr`, `source_ip_cidr`, `ip_version`, `ip_is_private`, `source_ip_is_private`, `port`, `port_range`, `source_port`, `source_port_range`, `network`, `protocol`, `process_name`, `process_path`, `process_path_regex`, `auth_user`, `rule_set`, `invert`) with `conflict` / `unsupported_field`.
   - On `action: "route"` (or implicit route): forbid `method`, `no_drop`, `sniffer`, `timeout`, `override_destination`, `server`, `strategy`, `disable_cache`, `rewrite_ttl`, `client_subnet` with `conflict`.
   - On `action: "reject"`: forbid `outbound`, `sniffer`, `timeout`, `override_destination`, `server`, `strategy` with `conflict`.
   - On `action: "hijack-dns"`: forbid `outbound`, `method`, `no_drop`, `sniffer`, `timeout`, `override_destination` with `conflict`.
   - On `action: "resolve"`: forbid `outbound`, `method`, `no_drop`, `sniffer`, `override_destination` with `conflict`.
4. **DNS `detour` and empty `dns.rules[]` (`VERIFY.md` F4 / `HERMES.md` P2-4)**:
   - Non-empty `detour` on `local`, `fakeip`, or `rcode://` DNS servers MUST emit `conflict` at `$.dns.servers[i].detour`.
   - An empty-matcher `dns.rules[]` entry MUST NOT be silently dropped: it either translates as a match-all rule (`MATCH,real-ip` / `MATCH,fake-ip` / default nameserver override / `rcode://refused` for `action: "reject"`) or, if incompatible with preceding rules/structure, emits an explicit error — never silently skipped!
5. **WireGuard conflicts (`VERIFY.md` F7 / `HERMES.md` P3-3)**:
   - Reject >1 IPv4 CIDR or >1 IPv6 CIDR in `local_address`/`address` with `engine_unsupported` at `$.outbounds[i].local_address` (or `$.endpoints[i].address`).
   - Reject simultaneous `peers[]` and top-level peer fields (`server`, `server_port`, `peer_public_key`, `pre_shared_key`, `reserved`) with `conflict`.

### 4.3 Zero-Skipped-Listener Gate
In Concord (`crates/config/src/listener/parse.rs`), a listener with an invalid or unsupported option is pushed to `profile.inbounds.skipped` with a `ListenerSkipped` warning instead of failing `load_raw`. `singbox-config` MUST convert EVERY entry in `profile.inbounds.skipped` AND every `server::build` error into a hard `engine_unsupported` / `invalid_value` diagnostic mapped back to the originating `$.inbounds[i]` JSONPath.

### 4.4 Explicitly Rejected Fields in v0.2 (Quick Reference)
The following recognized `sing-box` fields MUST return `unsupported_field` / `unsupported_value` / `engine_unsupported` with exact JSONPath:
- Top-level: `$.ntp`, `$.certificate`, `$.services` (`$.endpoints` is now **supported** for `wireguard`, `tailscale`, `masque`; any other endpoint `type` -> `unsupported_value`)
- Outbound TLS: `min_version`, `max_version`, `cipher_suites`, `curve_preferences`, `disable_sni` (except on `tuic`), `fragment`, `record_fragment`, `kernel_tx`, `kernel_rx`
- Server TLS (`inbounds[*].tls`): `acme`, `min_version`, `max_version`, `cipher_suites`, `curve_preferences`, `certificate_public_key_sha256`, `ech` on QUIC inbounds (`hysteria2`/`tuic`), `reality` on non-`vmess`/`vless`/`trojan` inbounds
- Server transport: `http` and `httpupgrade` on all server inbounds (`engine_unsupported`), `xhttp` on non-`vless` server inbounds (`engine_unsupported`), `ws` custom `headers` matching (if non-empty, see §5.4.3)
- Inbound TUN: `auto_redirect: true`, `endpoint_independent_nat: true`, `include_package`, `exclude_package`, `include_android_user`, `route_address_set`, `route_exclude_address_set`, `platform`
- Route: `protocol` outside `{"dns"}`, `clash_mode`, `wifi_ssid`, `wifi_bssid`, `geosite`/`geoip` (deprecated in 1.12), `network_type`, `network_is_expensive`, `network_is_constrained`, `default_network_strategy`, `route-options` (`override_address`, `override_port`, `tls_fragment`, etc.)
- DNS: `dns.disable_cache: true`, `dns.independent_cache: true`, `dns.reverse_mapping: true`, `dns.rules[*].rewrite_ttl`, `route.default_domain_resolver.disable_cache: true`, `route.default_domain_resolver.rewrite_ttl`
- Experimental: `clash_api.external_ui_download_url`, `clash_api.external_ui_download_detour`, `v2ray_api`, `cache_file.store_rdrc: true`, non-empty `cache_file.path`

---

## 5. Supported `sing-box` JSON Schema & Concord Translation (v0.2)

All `Listable<T>` fields accept either a single scalar `T` or an array `[T, ...]` unless noted as strictly scalar or array.

### 5.1 Top-Level Structure
| JSON Key | Type | Required | Concord Target |
|---|---|---|---|
| `log` | object | No | `general.log-level` + `bins/sing-box` log writer |
| `dns` | object | No | `dns` section |
| `inbounds` | array | No | `listeners` + `tun` + `sniffer` |
| `outbounds` | array | Yes (non-empty) | `proxies` + `proxy-groups` + built-ins (`DIRECT`, `REJECT`, `DNS`) |
| `endpoints` | array | No | **NEW v0.2**: `proxies` (`wireguard`/`masque`) + `mesh.tailscale` (`TAILSCALE` built-in) |
| `route` | object | No | `rules` + `rule-providers` + `dns.*` (`default_domain_resolver`) + `general.*` |
| `experimental` | object | No | `general.external-controller*`, `general.secret`, `general.external-ui*`, `general.mode`, `profile.store-*` |

### 5.2 `log`
Unchanged from v0.1 (`disabled`, `level`, `output`, `timestamp`).

### 5.3 `dns`
Preserves all v0.1 features (legacy `address` + 1.12 typed `servers[]`, `rules[]`, `final`, `strategy`, `fakeip`, `h3://`, `detour`, `address_resolver`/`domain_resolver`, `nameserver-policy`), plus v0.2 additions & fixes:
- **Per-server `strategy` & `client_subnet`** (now supported via Concord upstream URL fragments, audited in `crates/dns/src/client.rs:171-250`):
  - `strategy: "ipv4_only"` -> append `&disable-ipv6=true` (or `#disable-ipv6=true`)
  - `strategy: "ipv6_only"` -> append `&disable-ipv4=true`
  - `strategy: ""` / `"prefer_ipv4"` / `"prefer_ipv6"` -> dual-stack (no fragment filter)
  - `client_subnet` (IP or CIDR string, validated) -> append `&ecs=<cidr>` (on top-level `dns.client_subnet`, per-server, or `route.default_domain_resolver.client_subnet`)
- **Top-level `dns.strategy == "ipv6_only"`**: now **SUPPORTED** by appending `#disable-ipv4=true` to DNS upstreams and keeping `dns.ipv6: true`.
- **Top-level `dns.client_subnet`**: IP/CIDR applied as `#ecs=<cidr>` to network DNS upstreams (unless overridden per server).
- **`dns.servers[].detour` on `local`/`fakeip`/`rcode://`**: MUST return `conflict` at `$.dns.servers[i].detour` (closing v0.1 P2-4).
- **`dns.rules[]` additions**:
  - `type: "logical"`, `mode: "and" | "or"`, `rules: [...]`, `invert`: supported for FakeIP filter rules; if used with non-FakeIP `nameserver-policy` (which is flat key-based in Concord), return explicit `engine_unsupported` at `$.dns.rules[i]`.
  - Empty-matcher `dns.rules[]` (zero match conditions):
    - `action: "reject"` -> routes remaining queries to `rcode://refused` (emits `MATCH,real-ip` in `fake-ip-filter` if FakeIP enabled, and sets fallback/default `nameserver` to `rcode://refused` or fails with `conflict` if placed before non-matching rules that cannot be shadowed in Concord's flat `nameserver-policy`!).
    - `action: "route"` / `server: "<tag>"` with zero matchers -> sets effective default server (same ordering check; never silently ignored!).
  - `dns.disable_cache: true` remains explicit `unsupported_field` (Concord `crates/dns/src/resolver.rs:206-210` treats `cache-max-size: 0` as default size).
- **Interaction with `route.default_domain_resolver`**: see §5.7.1.

---

### 5.4 `inbounds` (Client Local Inbounds + 10 Server Protocol Inbounds)

All non-TUN inbounds translate into Concord's `listeners` array (`crates/config/src/listener/parse.rs`), served at runtime by `crates/inbound/` (local proxies) and `crates/proxy/src/server/` (protocol servers).

#### 5.4.1 Common Inbound Fields (All Non-TUN Inbounds)
| Field | Type | Default | Translation / Behavior |
|---|---|---|---|
| `type` | string | required | Local: `"socks" \| "http" \| "mixed" \| "tproxy" \| "redirect"` (and `"tun"`). Server (NEW v0.2): `"anytls" \| "hysteria2" \| "vmess" \| "vless" \| "trojan" \| "shadowsocks" \| "tuic" \| "shadowtls" \| "mieru" \| "snell"` |
| `tag` | string | required (unique) | `listeners[i].name` (usable in `route.rules[].inbound` -> `IN-NAME,<tag>`) |
| `listen` | string | `"::"` | `listeners[i].listen` (validated IPv4/IPv6 literal) |
| `listen_port` | u16 | required (`>0`) | `listeners[i].port` (NOTE: optional / `0` allowed ONLY when this inbound is referenced exclusively as an in-memory `shadowtls` `detour` target; see §5.4.4 #8) |
| `routing_mark` | u32 or hex `"0x..."` | `0` | `listeners[i].routing-mark` |
| `sniff` | bool | `false` | Enables Concord `sniffer.enable: true` for `HTTP`, `TLS`, `QUIC` |
| `sniff_override_destination` | bool | `false` | `sniffer.override-destination` (conflicting values across inbounds -> `conflict`) |
| `sniff_timeout` | duration | none | Accepted if omitted or `"300ms"` (Concord default); non-default value -> `unsupported_value` or documented notice? **Spec decision**: reject non-empty `sniff_timeout` with `unsupported_field` unless equal to `"300ms"` (Concord has no per-listener sniff timeout). |
| `domain_strategy` | string | `""` | `""` allowed; non-empty value -> `unsupported_field` at `$.inbounds[i].domain_strategy` (Concord listeners do not override global DNS IP strategy per-inbound). |
| `tcp_fast_open` | bool | `false` | `false` allowed; `true` -> `unsupported_value` at `$.inbounds[i].tcp_fast_open` (Concord listener sockets do not enable server-side TFO per-listener). |
| `tcp_multi_path` | bool | `false` | `false` allowed; `true` -> `unsupported_value` (or `general.tcp-concurrent`? Reject `true` explicitly). |
| `udp_fragment` | bool | `false` | `false` allowed; `true` -> `unsupported_value`. |
| `udp_timeout` | duration / int | none | Supported on `tun` (v0.1); on non-TUN inbounds -> `unsupported_field`. |
| `detour` | string | none | **ONLY valid on `type == "shadowtls"`** (referencing target inbound tag for detour folding). On any other inbound type -> `unsupported_field` at `$.inbounds[i].detour`. |

#### 5.4.2 Local Inbounds (`socks`, `http`, `mixed`, `tproxy`, `redirect`, `tun`)
Unchanged from v0.1 (`socks`/`http`/`mixed` with `users`, `tproxy`, `redirect`, single `tun` with `auto_redirect: true` and `endpoint_independent_nat: true` explicitly rejected as `engine_unsupported`).

#### 5.4.3 Shared Server `tls`, `transport`, and `multiplex` Objects (NEW v0.2)

##### Server `tls` Object (`$.inbounds[i].tls`)
**Critical Concord Confinement Rule (`crates/proxy/src/server/certs.rs:151-220`)**: Concord's `HomeDir::confine_profile_file_read` rejects certificate file paths outside `-D` (e.g., `/etc/sing-box/cert.pem` or `/etc/letsencrypt/live/...`), whereas Concord accepts **inline PEM strings directly**. Therefore, `singbox-config` MUST resolve `certificate_path`, `key_path`, and `ech.key_path` (relative to `-D`, or absolute as-is), read the PEM bytes during `translate_and_validate`, validate non-empty PEM content (catching missing/unreadable files during `sing-box check`), and emit the **inline PEM text** into Concord's `certificate`, `private-key`, and `ech-key` fields.

| Field | Type | Concord Listener Field | Rules & Constraints |
|---|---|---|---|
| `enabled` | bool | enables TLS | Default `false`. Required `true` on `anytls`, `hysteria2`, `tuic`. If `false`, any other non-default TLS key -> `conflict`! |
| `server_name` | string | `reality-config.server-names` (when REALITY enabled); informational on standard TLS | Accepted on standard TLS (Concord serves the configured certificate's SANs; does not reject SNI mismatch if cert matches); required (or `server_names`) when `reality.enabled == true`. |
| `certificate` | `string` or `string[]` | `certificate` | Inline PEM (array joined with `"\n"`). Conflict if combined with `certificate_path`. |
| `certificate_path` | string | `certificate` (read & inlined) | File path (relative to `-D` or absolute); validated readable PEM in `check`. |
| `key` | `string` or `string[]` | `private-key` | Inline PEM private key (array joined with `"\n"`). Conflict if combined with `key_path`. |
| `key_path` | string | `private-key` (read & inlined) | File path (relative to `-D` or absolute); validated readable PEM in `check`. |
| `alpn` | `string[]` | `alpn` (QUIC: `hysteria2`, `tuic`) | On `hysteria2`/`tuic`: mapped directly to Concord `alpn`. On TCP listeners (`anytls`, `vmess`, `vless`, `trojan`): Concord `Front::build` derives ALPN automatically from `HttpCarriers` (`h2` for gRPC/XHTTP, `http/1.1` for WS/XHTTP, empty for raw TCP; `crates/proxy/src/server/front.rs:55`). If `alpn` is omitted or empty -> OK; if `alpn` is set on TCP listener: accept common values matching carrier (`["http/1.1"]` on WS, `["h2"]` on gRPC, `["h2", "http/1.1"]` on `anytls`/XHTTP) and record an informational notice in `notices` that Concord's TCP server negotiates carrier ALPN; reject incompatible ALPN (e.g., `["h3"]` on TCP listener) with `unsupported_value` at `$.inbounds[i].tls.alpn`. |
| `ech` | object | `ech-key` (TCP listeners only) | `{ enabled: bool, key?: string\|string[], key_path?: string, pq_signature_schemes_enabled?: bool, dynamic_record_sizing_disabled?: bool }`. On TCP listeners (`anytls`, `vmess`, `vless`, `trojan`): when `enabled: true`, requires `key` or `key_path` (inlined as PEM into `ech-key`); `pq_signature_schemes_enabled` / `dynamic_record_sizing_disabled` when `true` -> `unsupported_value`. On QUIC listeners (`hysteria2`, `tuic`): `ech.enabled: true` -> **`engine_unsupported`** at `$.inbounds[i].tls.ech` (audited in `crates/config/src/listener/parse/quic.rs:32-35`). |
| `reality` | object | `reality-config` (`vmess`, `vless`, `trojan` only) | `{ enabled: bool, handshake: { server, server_port, detour? }, private_key, short_id: Listable<string>, max_time_difference?: duration }`. Maps `handshake` -> `dest: "<server>:<server_port>"` + `proxy`, `private_key` (32-byte raw URL-safe base64) -> `private-key`, `short_id` (even hex `<=16`) -> `short-id`, `max_time_difference` -> microseconds `max-time-difference`, `tls.server_name` -> `server-names`. Mutually exclusive with `certificate`/`key` (`conflict`). On non-`vmess`/`vless`/`trojan` -> `engine_unsupported`. |
| `acme` | object | **REJECT** | `unsupported_field` at `$.inbounds[i].tls.acme` (no ACME client in Concord). |
| `min_version` / `max_version` / `cipher_suites` / `curve_preferences` | any | **REJECT** | `unsupported_field` at `$.inbounds[i].tls.<field>`. |

*Certificate presence rule*:
- Providing `certificate`/`certificate_path` without `key`/`key_path` (or vice versa) -> `conflict`.
- On `hysteria2` / `tuic` with `tls.enabled: true` and neither cert nor key: allowed (Concord auto-generates a persistent self-signed cert per listener, `crates/proxy/src/server/certs.rs:302-306`).
- On `anytls` / `vmess` / `vless` / `trojan` with `tls.enabled: true` and `!reality.enabled`: BOTH cert and key are REQUIRED (`missing_required_field`).

##### Server `transport` Object (`$.inbounds[i].transport` on `vmess`, `vless`, `trojan`)
Audited in `crates/config/src/listener/parse.rs:514-521` and `crates/transport/src/server.rs:61-150`:

| `transport.type` | Allowed Inbounds | Concord Target | Supported Fields & Constraints |
|---|---|---|---|
| `"ws"` | `vmess`, `vless`, `trojan` | `ws-path` | `path` (string, default `"/"` -> `ws-path`). `max_early_data` (u32) & `early_data_header_name` (string): Concord's WS server natively decodes `Sec-WebSocket-Protocol` early data (`crates/transport/src/server.rs:295`); accept `max_early_data` (any u32) and `early_data_header_name` when omitted, `""`, or `"Sec-WebSocket-Protocol"` (case-insensitive), rejecting custom header names with `engine_unsupported`! `headers`: empty `{}` allowed; non-empty `headers` -> `engine_unsupported` at `$.inbounds[i].transport.headers` (Concord's WS server does not enforce custom inbound HTTP request header matching — never silently ignore an access-control header check!). |
| `"grpc"` | `vmess`, `vless`, `trojan` | `grpc-service-name` | `service_name` (string, required -> `grpc-service-name`). `idle_timeout` / `ping_timeout` / `permit_without_stream` -> `unsupported_field` if set on server. |
| `"xhttp"` | `vless` ONLY | `xhttp-config` | `path`, `host`, `mode` (`"auto"\|"stream-one"\|"stream-up"\|"packet-up"`), and server `extra` fields matching `crates/config/src/listener/parse/xhttp.rs` (`xPaddingBytes`, `xPaddingObfsMode`, `xPaddingKey`, `xPaddingHeader`, `xPaddingPlacement`, `xPaddingMethod`, `sessionPlacement`, `sessionKey`, `seqPlacement`, `seqKey`, `uplinkDataPlacement`, `uplinkDataKey`, `noSSEHeader`, `scStreamUpServerSecs`, `scMaxBufferedPosts`, `scMaxEachPostBytes`). Rejected on `vmess`/`trojan` with `engine_unsupported` at `$.inbounds[i].transport.type`. |
| `"http"` | **NONE** | **REJECT** | **`engine_unsupported`** at `$.inbounds[i].transport.type` (Concord `HttpCarriers` serves WS, gRPC, and VLESS XHTTP only). |
| `"httpupgrade"` | **NONE** | **REJECT** | **`engine_unsupported`** at `$.inbounds[i].transport.type` (Concord `HttpCarriers` does not serve server-side HTTPUpgrade). |

##### Server `multiplex` Object (`$.inbounds[i].multiplex` on `vmess`, `vless`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`)
Audited in `crates/config/src/listener/parse.rs:525-545`:
- `enabled` (bool, default `false`): note Concord listeners with `mux-option` accept sing-mux streams automatically; if `enabled: false`, omit `mux-option` (and reject `padding: true` or `brutal.enabled: true` as `conflict`).
- `padding` (bool) -> `mux-option.padding`.
- `brutal` (`{ enabled: bool, up_mbps: u32, down_mbps: u32 }`) -> `mux-option.brutal: { enabled, up: "<N> Mbps", down: "<N> Mbps" }`.
- Rejected on `anytls`, `mieru`, `snell`, `shadowtls` with `unsupported_field`.

#### 5.4.4 All 10 Server Protocol Inbounds (Exact Concord Field Mapping)

| # | `sing-box` `type` | Concord `listeners[].type` | Required Fields | Supported Optional Fields & Exact Mapping |
|---|---|---|---|---|
| 1 | **`anytls`** | `anytls` | `tag`, `listen_port`, `users[]`, `tls` (`enabled: true`, or wrapped by `shadowtls` detour) | `users[]`: `[{ name?: string, password: string }]` -> Concord `users` map (`name -> password`; single nameless user maps to `""`, multiple nameless users synthesize `"user-0"`, `"user-1"`, ...; duplicate non-empty names -> `invalid_value`). `padding_scheme`: `string[]` (or single `string`) -> joined by `"\n"` into Concord `padding-scheme` (validated by `ServerPadding::new` in dry-run!). `tls` (§5.4.3; cert+key required unless wrapped by `shadowtls`). |
| 2 | **`hysteria2`** | `hysteria2` | `tag`, `listen_port`, `users[]`, `tls` (`enabled: true`) | `users[]`: `[{ name?: string, password: string }]` -> `users` map. `up_mbps` (u32) -> `up: "<N> Mbps"`, `down_mbps` (u32) -> `down: "<N> Mbps"`. `ignore_client_bandwidth` (bool) -> `ignore-client-bandwidth` (if `true` while `up_mbps > 0` or `down_mbps > 0` -> `conflict` per sing-box spec). `obfs`: `{ type: "salamander" \| "gecko", password: string, min_packet_size?, max_packet_size? }` -> `obfs`, `obfs-password`, `obfs-min-packet-size`, `obfs-max-packet-size`. `masquerade`: string URL (`http://`, `https://`, `file://`) -> `masquerade`; OR object `{ type: "proxy", url, rewrite_host? }` -> `masquerade: "<url>"` (`rewrite_host: true` -> `engine_unsupported` if unsupported), `{ type: "file", directory }` -> `masquerade: "file://<directory>"`, `{ type: "string", ... }` -> **`engine_unsupported`** at `$.inbounds[i].masquerade.type`. `bbr_profile` -> `bbr-profile`, `cwnd`, `udp_mtu` -> `udp-mtu`, `brutal_debug` (`false` allowed; `true` -> `unsupported_value`), `tls` (§5.4.3, `alpn` supported, `ech` rejected), `multiplex`. |
| 3 | **`vmess`** | `vmess` | `tag`, `listen_port`*, `users[]` | `users[]`: `[{ name?: string, uuid: string, alterId?: u16 }]` (also accept `alter_id` alias; providing both -> `conflict`; note Concord VMess server is AEAD-only so `alterId > 0` MUST emit **`engine_unsupported`** at `$.inbounds[i].users[j].alterId` rather than silently refusing legacy MD5 clients — verified in `crates/proxy/src/server/vmess.rs:1`!). `tls` (optional; omitted/`enabled: false` serves plaintext VMess for reverse-proxy WS deployments), `transport` (`ws`, `grpc` supported; `http`/`httpupgrade`/`xhttp` -> `engine_unsupported`), `multiplex`. |
| 4 | **`vless`** | `vless` | `tag`, `listen_port`*, `users[]` | `users[]`: `[{ name?: string, uuid: string, flow?: string }]` (`flow` in `{"", "xtls-rprx-vision"}` -> `users[].flow`; other -> `unsupported_value`). `decryption` (optional Xray VLESS server decryption string e.g. `mlkem768x25519plus...`, or `""`/`"none"`) -> `decryption`. `tls` (optional; if omitted/`enabled: false` and no `decryption` and no `shadowtls` wrapper, set Concord `allow-insecure: true` so reverse-proxy plain VLESS works, matching sing-box!). `transport` (`ws`, `grpc`, `xhttp` supported; `http`/`httpupgrade` -> `engine_unsupported`; Vision + non-TCP transport -> `conflict`), `multiplex` (Vision + multiplex -> `conflict`). |
| 5 | **`trojan`** | `trojan` | `tag`, `listen_port`*, `users[]` | `users[]`: `[{ name?: string, password: string }]` -> `users`. `tls` (optional; if omitted/`enabled: false` and no `shadowtls` wrapper, emit `allow-insecure: true` for reverse-proxy deployments, or serve TLS/REALITY when `tls.enabled: true`). `transport` (`ws`, `grpc` supported; `http`/`httpupgrade`/`xhttp` -> `engine_unsupported`). `multiplex`. `fallback` / `fallback_for_alpn`: **`engine_unsupported`** at `$.inbounds[i].fallback*` (Concord Trojan server has no fallback HTTP target). |
| 6 | **`shadowsocks`** | `shadowsocks` | `tag`, `listen_port`*, `method`, (`password` or `users[]`) | `method` -> `cipher` (AEAD + SS-2022 ciphers). `password` -> `password`. `users[]`: `[{ name: string, password: string }]` -> Concord `users` map (`name -> password`). `network`: `""` -> `udp: true`; `"tcp"` -> `udp: false`; `"udp"` -> `unsupported_value` (Concord SS listener always binds TCP). `managed`: `false` allowed; `true` -> `unsupported_value`. `multiplex`. |
| 7 | **`tuic`** | `tuic` | `tag`, `listen_port`, `users[]`, `tls` (`enabled: true`) | `users[]`: `[{ name?: string, uuid: string, password: string }]` -> Concord `users` map (`uuid -> password`; duplicate UUIDs -> `invalid_value`). `congestion_control` (`cubic`\|`new_reno`\|`bbr`) -> `congestion-controller`. `auth_timeout` (duration -> ms) -> `authentication-timeout`. `zero_rtt_handshake`: `true` allowed (Concord TUIC server enables 0-RTT natively, `crates/proxy/src/server/tuic.rs:77`); `false` allowed with informational notice (cannot disable 0-RTT in Concord TUIC server). `heartbeat`: if set -> `unsupported_field` (Concord TUIC server sets `keep_alive: None`). `max_idle_time` (duration -> ms) -> `max-idle-time`, `max_udp_relay_packet_size` -> `max-udp-relay-packet-size`, `tls` (§5.4.3, `alpn` supported, `ech` rejected), `multiplex`. |
| 8 | **`shadowtls`** | **Detour-folded** into target listener's `shadow-tls` | `tag`, `listen_port`, `detour`, (`handshake` unless v3 + `wildcard_sni != "off"`) | `version` (`1 \| 2 \| 3`, default `1`), `password` (v2), `users[]` (`[{ name, password }]`, required for v3), `handshake: { server, server_port, detour? }` -> `handshake: { dest: "<server>:<server_port>", proxy }`, `handshake_for_server_name: { sni: { server, server_port, detour? } }` -> `handshake-for-server-name`, `strict_mode` -> `strict-mode`, `wildcard_sni` (`""`\|`"off"`\|`"authed"`\|`"all"`) -> `wildcard-sni`. **Folding rules below.** |
| 9 | **`mieru`** | `mieru` | `tag`, `listen_port`, `transport`, `users[]` | `transport`: `"TCP" \| "UDP"` (case-insensitive normalized to `"TCP"`/`"UDP"`). `users[]`: `[{ name/username, password }]` -> Concord `users` map (accept `name` or `username`, reject both simultaneously as `conflict`). `traffic_pattern` -> `traffic-pattern`. `user_hint_is_mandatory` -> `user-hint-is-mandatory`. `tcp_idle_timeout` (duration or u64 secs, `0` or `>= 60`) -> `tcp-idle-timeout`. |
| 10 | **`snell`** | `snell` | `tag`, `listen_port`*, `psk` | `psk` -> `psk` (non-empty). `version`: `1..=6` (default `4`). `mode`: v6 only -> `mode`. `network`: `""` -> `udp: true`, `"tcp"` -> `udp: false`, `"udp"` -> `unsupported_value`. `obfs`: `{ mode: "http" \| "tls", host?: string }` -> `obfs-opts` (rejected on v6). |

*\*`listen_port` may be omitted / `0` ONLY on an inbound that is the `detour` target of a `shadowtls` inbound.*

##### ShadowTLS Inbound Detour-Folding Rules (§5.4.4 #8)
In `sing-box`, a `shadowtls` inbound listens on `listen:listen_port` and hands authenticated decrypted streams in-memory to `detour: "<target_tag>"`. In Concord, `shadow-tls` is a front security wrapper (`TcpSecurity::Wrapped(Security::WithUser(UserSecurity::ShadowTls))` / `SsServer.security` / `SnellServer.security`) attached directly to a protocol listener.
1. `detour` MUST reference an existing inbound `<target_tag>` of type `shadowsocks`, `snell`, `vmess`, `vless`, `trojan`, or `anytls`.
   - Any other target inbound type (e.g., `socks`, `http`, `mixed`, `tuic`, `hysteria2`, `mieru`, `tun`, `tproxy`, `redirect`, or another `shadowtls`) -> **`engine_unsupported`** at `$.inbounds[i].detour`.
   - Missing target tag -> **`invalid_value`** at `$.inbounds[i].detour`.
2. Target `<target_tag>` MUST NOT have `tls.enabled: true` or `tls.reality.enabled: true` (Concord security modes are mutually exclusive -> **`conflict`** at `$.inbounds[i].detour`).
3. If `<target_tag>` has NO `listen_port` (or `listen_port == 0`, standard sing-box detour-only inner inbound):
   - Emit ONE Concord listener using `shadowtls`'s `listen`/`listen_port` and `<target_tag>`'s protocol config + `shadow-tls: { enable: true, ... }`.
   - Listener `name`: use `<shadowtls.tag>` (and if any `route.rules[].inbound` references `<target_tag>`, rewrite `IN-NAME,<target_tag>` -> `IN-NAME,<shadowtls.tag>`, noting both tags refer to the same folded pipeline).
   - If two `shadowtls` inbounds target the same `<target_tag>`, emit two separate Concord listeners (one per `shadowtls` inbound, each cloning `<target_tag>`'s protocol config) — UNLESS `route.rules[].inbound` references `<target_tag>` ambiguously, in which case expand `IN-NAME,<target_tag>` into `OR,((IN-NAME,<stls1>),(IN-NAME,<stls2>))`!
4. If `<target_tag>` ALSO has its own `listen_port > 0`:
   - Emit `<target_tag>`'s own listener on its own `listen:listen_port` (without `shadow-tls`), AND emit a second folded listener named `<shadowtls.tag>` on `shadowtls`'s `listen:listen_port` with `<target_tag>`'s protocol config + `shadow-tls`.

---

### 5.5 `outbounds` & `endpoints` (20 Outbound Types + Endpoints)

#### 5.5.1 Common Dialer Fields (Protocol Outbounds)
Preserves all v0.1 fields (`detour`, `bind_interface`, `routing_mark`, `tcp_fast_open`, `tcp_multi_path`, `domain_strategy`, `network`), plus v0.2 addition:
- **`domain_resolver`** (sing-box 1.12, string or `{ server, strategy?, client_subnet?, disable_cache?, rewrite_ttl? }`):
  - Validated with the exact same rules as `route.default_domain_resolver` (§5.7.1).
  - If outbound `server` is a domain name (not an IP literal): translated into Concord `dns.proxy-server-nameserver-policy["<server>"] = [<upstream_url>]` (requiring non-empty `dns.proxy-server-nameserver`, which defaults to `route.default_domain_resolver` or `dns.final`).
  - If two outbounds share the exact same domain `server` with **different** `domain_resolver` upstreams -> **`conflict`** at `$.outbounds[i].domain_resolver`.
  - If outbound `server` is already an IP literal, `domain_resolver` is validated (valid tag/fields) and has no effect on dialing.

#### 5.5.2 v0.1 Outbound Types (1–14) — Preserved & Hardened
All 14 v0.1 outbound types remain supported (`direct`, `block`, `dns`, `selector`, `urltest`, `vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`, `wireguard`, `socks`, `http`), with:
- All 6 Xray-unique extensions intact (`xtls-rprx-vision`, REALITY + `support_x25519_mlkem768`, XHTTP + `extra` + `downloadSettings`, VLESS ML-KEM-768 `encryption`, uTLS fingerprints, `multiplex`/sing-mux).
- Hardening fixes applied (`tls.enabled: false` conflicts, SS `v2ray-plugin` allowlist, WireGuard multi-CIDR & dual-peers conflicts).
- ShadowTLS `detour` folding supported on `shadowsocks`, `vmess`, `vless`, `trojan` (plus new `anytls`, `snell`).

#### 5.5.3 New v0.2 Outbound Types (15–20)

| # | `sing-box` `type` | Concord Target | Required Fields | Supported Optional Fields & Exact Mapping |
|---|---|---|---|---|
| 15 | **`anytls`** | `proxies` (`type: anytls`) | `tag`, `server`, `server_port`, `password`, `tls` (`enabled: true`) | `idle_session_check_interval` (duration or secs -> `idle-session-check-interval` u32), `idle_session_timeout` (duration or secs -> `idle-session-timeout` u32), `min_idle_session` (u32 -> `min-idle-session`), `client_metadata` (string -> `client-metadata`), `disable_reuse` (bool -> `disable-reuse`), `tls` (`server_name` -> `sni`, `insecure` -> `skip-cert-verify`, `alpn`, `certificate`/`certificate_path`, `utls` -> `client-fingerprint`, `ech`; `reality` -> `engine_unsupported`), common dialer fields (`detour` to `shadowtls` supported via folding). |
| 16 | **`naive`** | `proxies` (`type: naive`) | `tag`, `server`, `server_port`, `tls` (`enabled: true`) | Pure-Rust NaiveProxy H2/H3 client (`crates/proxy/src/naive/`). `username`, `password`, `quic` (bool: `false`=HTTPS/H2, `true`=QUIC/H3), `quic_congestion_control` (`""`\|`"bbr"`\|`"cubic"`\|`"reno"` -> `quic-congestion-control`; `"bbr2"` -> **`engine_unsupported`**; other -> `invalid_value`), `insecure_concurrency` (u32 -> `insecure-concurrency`), `extra_headers` (map -> `headers`), `udp_over_tcp` (bool or `{ enabled, version }` -> `udp-over-tcp` + `udp-over-tcp-version` + `udp: true`), `stream_receive_window` (u64 bytes or size string -> `stream-receive-window`), `quic_session_receive_window` (u64 -> `quic-session-receive-window`), `tls` (`server_name` -> `sni`, `insecure` -> `skip-cert-verify`, `ech` -> `ech-opts`; `reality`, `certificate`/`certificate_path`, non-empty `alpn`, `utls.enabled: true` -> **`engine_unsupported`** matching `crates/config/src/proxy/parse/naive.rs:7-16`!), common dialer fields. |
| 17 | **`shadowtls`** | **Detour-folded** into inner outbound | `tag`, `server`, `server_port`, `tls` (`enabled: true`) | `version` (`1 \| 2 \| 3`, default `1`), `password` (required when `version >= 2`), `tls` (`server_name` -> `host`/`sni`, `insecure` -> `skip-cert-verify`, `alpn`, `certificate`/`certificate_path`, `utls` -> `client-fingerprint`; `reality`/`ech` -> `engine_unsupported`), common dialer fields (forwarded to inner outbound's `CommonOpts` including chained `detour` -> `dialer-proxy`). **Folding rules below.** |
| 18 | **`mieru`** | `proxies` (`type: mieru`) | `tag`, `server`, (`server_port` or `port_range`), `transport`, `username`, `password` | `port_range` (`"start-end"` or `"start:end"` normalized to `"start-end"`; mutually exclusive with `server_port` -> `conflict`), `transport` (`"TCP"` or `"UDP"`, case-normalized to uppercase), `multiplexing` (`""`\|`"MULTIPLEXING_DEFAULT"`\|`"MULTIPLEXING_OFF"`\|`"MULTIPLEXING_LOW"`\|`"MULTIPLEXING_MIDDLE"`\|`"MULTIPLEXING_HIGH"`), `handshake_mode` (`""`\|`"HANDSHAKE_DEFAULT"`\|`"HANDSHAKE_STANDARD"`\|`"HANDSHAKE_NO_WAIT"`), `traffic_pattern` -> `traffic-pattern`, common dialer fields (`udp: true` unless `network == "tcp"`). |
| 19 | **`snell`** | `proxies` (`type: snell`) | `tag`, `server`, `server_port`, `psk` | `version` (`1..=6`, default `4`; v1/v2 forbid UDP so default `udp: false` for v1/v2 and reject `network == "udp"`, default `udp: true` for v3–v6), `reuse` (bool -> `reuse`), `obfs` (`{ mode: "http" \| "tls", host?: string }` -> `obfs-opts`; rejected on v6), `mode` & `userkey` (v6 only, `userkey.len() <= 255`), `client_fingerprint` -> `client-fingerprint`, common dialer fields (`detour` to `shadowtls` supported via folding). |
| 20 | **`masque`** | `proxies` (`type: masque`) | `tag`, `server`, `server_port`, `private_key`, `public_key`, (`local_address`/`address` unless `network == "h3-l4proxy"`) | Pure-Rust Cloudflare WARP / RFC 9484 MASQUE client (`crates/proxy/src/masque/`). `local_address`/`address` (max 1 IPv4 + 1 IPv6 -> `ip`, `ipv6`), `uri` (fixed `http://`/`https://` URI, default `"https://cloudflareaccess.com"`), `sni` or `tls.server_name` -> `sni`, `tls.insecure` -> `skip-cert-verify`, `mtu` (`40..=65535`, default `1280`), `handshake_timeout` (duration -> secs `u64`), `network` (`""`\|`"h3-ip"`\|`"h3-l4proxy"`), `congestion_control` -> `congestion-controller`, `cwnd`, `bbr_profile` -> `bbr-profile`, `remote_dns_resolve` -> `remote-dns-resolve`, `dns` (literal UDP/TCP servers -> `dns`), common dialer fields (`udp: true`). |

##### ShadowTLS Outbound Detour-Folding Rules (§5.5.3 #17)
In `sing-box`, a `shadowtls` outbound is never routed to directly; an inner outbound sets `detour: "<stls_tag>"`.
1. Supported inner outbound types that may set `detour: "<stls_tag>"`:
   - `shadowsocks` -> folds into Concord `ss` `plugin: "shadow-tls"` + `plugin-opts` + `client-fingerprint` (error `conflict` if `ss` already has `plugin`).
   - `snell` -> folds into Concord `snell` `obfs-opts: { mode: "shadow-tls", ... }` + `client-fingerprint` (error `conflict` if `snell` already has `obfs`).
   - `vmess`, `vless`, `trojan`, `anytls` -> folds into Concord `tls: true` + `servername`/`sni` + `alpn` + `skip-cert-verify` + `certificate` + `client-fingerprint` + `shadow-tls-opts: { password, version }` (error `conflict` if inner outbound already has `tls.enabled: true` / `reality` / `ech`, or if `trojan` specifies conflicting TLS!).
2. **Address & dialer inheritance**:
   - The inner outbound dials `<stls>.server:<stls>.server_port` (the ShadowTLS server endpoint). An inner outbound referencing a `shadowtls` `detour` MAY omit `server` and `server_port` (or specify placeholder values, which are superseded by `<stls>.server:<stls>.server_port` with an informational notice).
   - If `<stls>` itself has `detour` / `bind_interface` / `routing_mark` / `tcp_fast_open` / `tcp_multi_path` / `domain_strategy`, those become the folded outbound's `CommonOpts` (error `conflict` if both inner and `<stls>` specify different non-empty dialer fields!).
3. **Unfoldable references (fail closed)**:
   - Any direct reference to `<stls_tag>` from `route.rules[]`, `route.final`, `selector.outbounds`, `urltest.outbounds`, `dns.servers[].detour`, `rule_set[].download_detour`, OR from an unsupported inner outbound type (`socks`, `http`, `wireguard`, `hysteria2`, `tuic`, `naive`, `mieru`, `masque`, another `shadowtls`) -> **`engine_unsupported`** at the referencing JSONPath.
   - An unreferenced `shadowtls` outbound is still validated (fields, TLS, version/password) during `check`, and NOT emitted into Concord `proxies`.

#### 5.5.4 `endpoints[]` (NEW v0.2: `wireguard`, `masque`, `tailscale`)
In `sing-box` 1.12+, `wireguard` and `tailscale` (and WARP/MASQUE) live under top-level `endpoints[]` and their `tag`s are referenced identically to `outbounds[]` tags in `route.rules[]`, `route.final`, `selector`/`urltest`, and `detour`.
- `endpoints[].tag` shares the global unique tag namespace with `outbounds[].tag` (duplicates across `outbounds` and `endpoints` -> `conflict`).
- **Supported `endpoints[].type` values**:
  1. **`"wireguard"`**: Translates identically to `wireguard` outbound (§5.5.2), supporting sing-box 1.12 `address` (CIDR list, max 1 v4 + 1 v6), `private_key`, `peers[]` (`address`, `port`, `public_key`, `pre_shared_key`, `allowed_ips`, `reserved`, `persistent_keepalive_interval`), `mtu`, `system` (`false` allowed; `true` -> `unsupported_value`), `listen_port` (non-zero -> `unsupported_field` since Concord WG outbound does not pin a local listen port), common dialer fields.
  2. **`"masque"`**: Translates identically to `masque` outbound (§5.5.3 #20).
  3. **`"tailscale"`**:
     - At most ONE `tailscale` endpoint per config (a second -> `conflict` at `$.endpoints[j]`).
     - Supported fields -> Concord `mesh.tailscale` (`enable: true`, audited in `crates/config/src/mesh.rs`):
       - `tag` (mapped to Concord built-in outbound name `TAILSCALE` everywhere it is referenced!)
       - `state_directory` -> `state-dir`
       - `auth_key` -> `auth-key`
       - `control_url` -> `control-url` (validated `http://` or `https://` authority URL)
       - `ephemeral` -> `ephemeral`
       - `hostname` -> `hostname`
       - `accept_routes` -> `accept-routes`
       - `exit_node` -> `exit-node`
       - `exit_node_allow_lan_access` -> `exit-node-allow-lan-access`
       - `detour` -> `dialer-proxy` (cannot reference self -> `conflict`)
       - `bind_interface` -> `interface-name`
       - `routing_mark` -> `routing-mark`
     - Unsupported Tailscale endpoint fields (`advertise_routes`, `advertise_exit_node`, `advertise_tags`, `udp_timeout`, `relay_server_port`, `relay_server_static_endpoints`, `system_interface`, `system_interface_name`, `system_interface_mtu`, `use_netstack: false`, `route_all: true`): explicit `unsupported_field` / `unsupported_value` at `$.endpoints[i].<field>`.
     - **Explicit `tsnet` Availability Gate (NEVER SILENT)**:
       - Concord's Tailscale runtime dynamically loads a Go-compiled shared library (`libconcord_tsnet.so`) via `dlopen` (`crates/tsnet/src/lib.rs:59-160`).
       - Static `musl` binaries (`target_env = "musl"` + `+crt-static`) cannot `dlopen` `libconcord_tsnet.so`, and `glibc` binaries built without a Go toolchain do not ship `libconcord_tsnet.so`.
       - During `translate_and_validate` (both `check` and `run`):
         1. Full schema validation and `RawConfig.mesh.tailscale` translation + `concord_config::load_raw` MUST run first (reporting any schema/value error immediately).
         2. Then probe `tsnet` runtime availability (`#[cfg(all(target_os = "linux", target_env = "musl"))]` -> always unavailable; otherwise check `concord_tsnet::Library::get()` or library candidate presence).
         3. If unavailable, return **`engine_unsupported`** at `$.endpoints[i]` with message: `"tailscale endpoint requires libconcord_tsnet.so (Go tsnet runtime), which is unavailable in this build/environment"`.
         4. **Never** return `OK` on `check` if `run` cannot start the Tailscale node!
  4. Any other `endpoints[].type` -> `unsupported_value` at `$.endpoints[i].type`.
- If a user writes `"type": "tailscale"` inside `outbounds[]` -> `unsupported_value` at `$.outbounds[i].type` with hint to declare it under `endpoints[]`.

---

### 5.6 Shared Outbound `tls` & `transport` Objects
Unchanged from v0.1, with hardening fix F1 (`tls.enabled: false` conflicts with any non-default TLS field) and `shadowtls` detour folding (§5.5.3 #17).

---

### 5.7 `route` (v0.2 Production 1.12 Compatibility)

#### Top-Level `route` Fields
| Field | Type | Translation / Behavior |
|---|---|---|
| `rules` | array | Ordered routing rules (see §5.7.2) |
| `rule_set` | array | Inline, local `source`, **local `binary` (`.srs`)**, and **remote `binary`/`source`** rule-sets (see §5.8) |
| `final` | string | Validated outbound/endpoint/group tag -> terminal `MATCH,<tag>` rule (defaults to first outbound tag if omitted and no unconditional terminal rule precedes it) |
| `default_domain_resolver` | **string or object** | **NEW v0.2**: Maps to Concord DNS `proxy-server-nameserver` + `direct-nameserver` (see §5.7.1) |
| `auto_detect_interface` | bool | Maps to Concord `tun.auto-detect-interface` |
| `default_interface` | string | Maps to Concord `general.interface-name` |
| `default_mark` | u32 or hex | Maps to Concord `general.routing-mark` |
| `find_process` | bool | **NEW v0.2**: `true` -> `general.find-process-mode: "strict"`, `false` -> `"off"` |

#### 5.7.1 `route.default_domain_resolver` (NEW v0.2)
Accepts either:
- **String form**: `"<dns_server_tag>"`
- **Object form**:
  - `server` (string, required): MUST reference an existing tag in `dns.servers[]` that is NOT a `fakeip` server (referencing `fakeip` -> `conflict`).
  - `strategy` (string, optional): `""` / `"prefer_ipv4"` / `"prefer_ipv6"` (dual-stack), `"ipv4_only"` (appends `#disable-ipv6=true`), `"ipv6_only"` (appends `#disable-ipv4=true`). Unknown value -> `invalid_value`.
  - `client_subnet` (string IP/CIDR, optional): validated IP or CIDR -> appends `#ecs=<cidr>` on the resolved Concord DNS upstream URL.
  - `disable_cache` (bool, default `false`): `true` -> `unsupported_value` at `$.route.default_domain_resolver.disable_cache` (Concord DNS always caches).
  - `disable_optimistic_cache` (bool, default `false`): `true` -> `unsupported_value`.
  - `rewrite_ttl` (u32, optional): if present -> `unsupported_field` at `$.route.default_domain_resolver.rewrite_ttl`.

**Translation to Concord DNS**:
1. Resolve `<server>` to its Concord upstream URL string (e.g., `udp://223.5.5.5:53`, `https://dns.alidns.com/dns-query`, `system://`) and attach any `#ecs=...` and `#disable-ipv4=true`/`#disable-ipv6=true` fragment parameters.
2. Emit into Concord:
   - `dns.enable: true`
   - `dns.proxy-server-nameserver`: include the resolved upstream URL (appending/deduplicating if `dns.rules[]` `outbound: "any"` also populated it).
   - `dns.direct-nameserver`: include the resolved upstream URL.
   - `dns.default-nameserver`: if `default-nameserver` would otherwise be empty and the resolved upstream is pure-IP or `system://`, use it; otherwise keep Concord's pure-IP bootstrap server.
   - `dns.nameserver`: if `dns.servers` was provided and `dns.final` is omitted, default `dns.nameserver` to the `default_domain_resolver` upstream (or first server) so Concord's `enable && !nameserver.is_empty()` invariant holds.

#### 5.7.2 `route.rules[]` (v0.2 Expanded Matchers, Actions & Logical Rules)

**Supported Match Conditions** (all accept `Listable<T>` unless strictly scalar/bool):
| `sing-box` Field | Type | Concord Rule Translation | Notes |
|---|---|---|---|
| `domain` | `Listable<string>` | `DOMAIN,<v>` | v0.1 |
| `domain_suffix` | `Listable<string>` | `DOMAIN-SUFFIX,<v>` | Strip leading `.`; v0.1 |
| `domain_keyword` | `Listable<string>` | `DOMAIN-KEYWORD,<v>` | v0.1 |
| `domain_regex` | `Listable<string>` | `DOMAIN-REGEX,<v>` | v0.1 |
| `ip_cidr` | `Listable<CIDR>` | `IP-CIDR,<v>[,no-resolve]` / `IP-CIDR6,<v>[,no-resolve]` | Omit `no-resolve` if a prior `action: "resolve"` rule appeared (see below) |
| `source_ip_cidr` | `Listable<CIDR>` | `SRC-IP-CIDR,<v>` | v0.1 |
| `ip_version` | **integer (`4` or `6`)** | **NEW v0.2**: `4` -> `IP-CIDR,0.0.0.0/0`; `6` -> `IP-CIDR6,::/0` | Triggers DNS resolution on domain flows (matching sing-box IP-rule semantics!). Any integer other than `4` or `6` -> `invalid_value` at `$.route.rules[i].ip_version`. |
| `ip_is_private` | **bool** | **NEW v0.2**: `true` -> `GEOIP,LAN` (built-in, zero MMDB needed; verified `crates/rules/src/compile.rs:434`); `false` -> `NOT,(GEOIP,LAN)` | Exact built-in private/LAN IP matcher |
| `source_ip_is_private` | **bool** | **NEW v0.2**: `true` -> `SRC-GEOIP,LAN`; `false` -> `NOT,(SRC-GEOIP,LAN)` | Built-in, zero MMDB needed |
| `port` | `Listable<u16>` | `DST-PORT,<v>` | v0.1 |
| `port_range` | `Listable<string>` | `DST-PORT,<start>-<end>` | `"start:end"` -> `"start-end"`; v0.1 |
| `source_port` | `Listable<u16>` | `SRC-PORT,<v>` | v0.1 |
| `source_port_range` | **Listable<string>** | **NEW v0.2**: `SRC-PORT,<start>-<end>` | `"start:end"` -> `"start-end"` |
| `network` | `Listable<"tcp"\|"udp">` | `NETWORK,<TCP\|UDP>` | v0.1 |
| `inbound` | `Listable<string>` | `IN-NAME,<tag>` | Validated against `inbounds[].tag` (rewritten per §5.4.4 if target of folded `shadowtls`) |
| `auth_user` | **Listable<string>** | **NEW v0.2**: `IN-USER,<v>` | Verified in Concord `Cond::InUser` |
| `process_name` | `Listable<string>` | `PROCESS-NAME,<v>` | v0.1 |
| `process_path` | `Listable<string>` | `PROCESS-PATH,<v>` | v0.1 |
| `process_path_regex` | **Listable<string>** | **NEW v0.2**: `PROCESS-PATH-REGEX,<v>` | Verified in Concord `Cond::ProcessPathRegex` |
| `rule_set` | `Listable<string>` | `RULE-SET,<tag>[,src][,no-resolve]` | Validated against `route.rule_set[].tag` |
| `rule_set_ip_cidr_match_source` (alias `rule_set_ipcidr_match_source`) | **bool** | **NEW v0.2**: appends `,src` to `RULE-SET,<tag>` | Requires `rule_set` on same rule (else `conflict`). Providing both canonical and legacy alias -> `conflict`. |
| `rule_set_ip_cidr_accept_empty` | **bool** | **NEW v0.2**: accepted when `false` (default); `true` -> `unsupported_value` | Never silently alter match semantics |
| `protocol` | `Listable<string>` | `"dns"` -> `DST-PORT,53` + `tun.dns-hijack` | Non-`"dns"` -> `engine_unsupported` |
| `invert` | bool | Wraps composite condition in `NOT,(<cond>)` | Forbidden on zero-matcher rules (`invalid_value`) |

**Logical Rules (`type: "logical"`, NEW v0.2)**:
- `type`: `"logical"` (default `"default"` when omitted)
- `mode`: `"and" | "or"` (required when `type == "logical"`)
- `rules`: non-empty array of sub-rule condition objects (no target/action on sub-rules; nested logical rules allowed up to Concord's nesting limit)
- `invert`: optional bool (wraps resulting `AND`/`OR` in `NOT,(...)`)
- Translates cleanly to Concord `AND,((...),(...))` and `OR,((...),(...))`!

**Supported Actions & Match-All (Action-Only) Semantics (NEW v0.2)**:
| `action` | Zero-Matcher Behavior | Concord Target | Action-Specific Validation |
|---|---|---|---|
| `"route"` (or omitted with `outbound`) | **Match-all**: emits `MATCH,<outbound>` | `<outbound>` (or `DIRECT`/`REJECT`/`TAILSCALE`) | `outbound` required. Forbids `method`, `no_drop`, `sniffer`, `timeout`, `override_destination`. |
| `"reject"` | **Match-all**: emits `MATCH,REJECT` (or `MATCH,REJECT-DROP`) | `REJECT` (`method: "default"`/omitted) or `REJECT-DROP` (`method: "drop"`) | `no_drop: false` allowed; `no_drop: true` -> `unsupported_value`. Forbids `outbound`, `sniffer`, `timeout`, `override_destination`. |
| `"hijack-dns"` | **Match-all**: emits `MATCH,<dns-tag>` | Synthetic `ProxyKind::Dns` + `tun.dns-hijack` | Forbids `outbound`, `method`, `no_drop`, `sniffer`, `timeout`, `override_destination`. |
| `"sniff"` | **Global non-terminal**: enables Concord `sniffer.enable: true` | N/A (non-terminal) | Forbids `outbound`, `method`, `no_drop`, and all non-`inbound` matchers (§4.2 #3). If `inbound` is present, validate tags exist and emit informational notice that Concord sniffing applies globally. `sniffer` list (only subset of `["http","tls","quic"]` allowed; others -> `unsupported_value`), `override_destination` -> `sniffer.override-destination`, `timeout` (non-default -> `unsupported_value`). |
| `"resolve"` | **Global non-terminal**: marks subsequent IP rules to resolve DNS (omits `no-resolve`) | N/A (non-terminal) | Supports bare `{"action": "resolve"}` or with `strategy` matching global DNS strategy. Per-rule `server`, `rewrite_ttl`, `disable_cache: true`, `client_subnet`, or per-rule matchers -> `unsupported_field` / `engine_unsupported` (Concord cannot scope `resolve` to arbitrary rules). |

*Terminal `MATCH` short-circuit rule*: If a match-all terminal rule (`MATCH,...`) is emitted by `route.rules[]`, stop emitting subsequent unreachable `route.rules[]` and omit the automatic trailing `MATCH,<route.final>` (while still validating every rule in `route.rules[]` and `route.final` for syntax, types, unknown keys, and cross-references!).

---

### 5.8 `.srs` Binary Rule-Sets & Remote Rule-Sets (NEW v0.2)

#### 5.8.1 `route.rule_set[]` Schema
| `type` | `format` | Required Fields | Optional Fields | Behavior |
|---|---|---|---|---|
| `"inline"` | omitted | `tag`, `rules[]` | — | Translated to Concord `rule-providers.<tag>` (`type: inline`, `behavior: classical`, `payload: [...]`). |
| `"local"` | `"source"` | `tag`, `path` | — | Reads JSON rule-set file (`version` `1..=4`, `rules[]`) relative to `-D` (or absolute), translates to Concord `inline` provider. |
| `"local"` | **`"binary"`** (`.srs`) | `tag`, `path` | — | **NEW v0.2**: Reads `.srs` file relative to `-D` (or absolute), parses via clean-room `singbox-config::srs` decoder (§5.8.2), translates to Concord `inline` provider (picking optimal `behavior`: `domain`, `ipcidr`, or `classical`). |
| **`"remote"`** | **`"binary"` \| `"source"`** | `tag`, `format`, `url` | `download_detour` (outbound/endpoint/group tag), `update_interval` (Go duration, default `"24h"`, must be `> 0`) | **NEW v0.2**: Validated offline in `check` (no network I/O); fetched, parsed, cached to `<directory>/cache/rule-sets/<sanitized-tag>.txt`, and hot-reloaded via `Control::rule_provider_update` in `run` (§5.8.3). |

#### 5.8.2 Clean-Room `.srs` Binary Format Specification (`crates/singbox-config/src/srs.rs`)
Authored strictly clean-room from public `.srs` wire format documentation (NO GPL code copied):

1. **Container Header & Compression**:
   - **Magic** (3 bytes): ASCII `"SRS"` (`[0x53, 0x52, 0x53]`). Mismatch -> `invalid_value` at `$.route.rule_set[i].path` (or fetch error at runtime).
   - **Version** (1 byte, `u8`):
     - **Supported versions**: `1`, `2`, `3`, `4` (stated honestly: v1–v4 header accepted; all Concord-translatable item types decoded; any v2/v3/v4 item type unsupported by Concord fails closed with `engine_unsupported` naming the item type).
     - `0` or `> 4` -> `unsupported_value`.
   - **Body**: Standard RFC 1950 **zlib** stream (decompressed with `flate2::read::ZlibDecoder` under a strict byte budget: max compressed read 64 MiB, max decompressed output 256 MiB to prevent zip bombs).

2. **Decompressed Stream Framing**:
   - `rule_count`: unsigned LEB128 (`uvarint`, max 10 bytes).
   - Followed by `rule_count` sequential rules. Each rule starts with `rule_type: u8`:
     - **`0x00` (Default Rule)**: sequence of `[item_type: u8][item_payload...]` terminated by `0xFF`, followed by `invert: u8` (`0x00` = false, `0x01` = true; any other byte -> `invalid_value`).
     - **`0x01` (Logical Rule)**: `mode: u8` (`0x00` = `and`, `0x01` = `or`), `sub_rule_count: uvarint`, `sub_rule_count` recursive rules, followed by `invert: u8`.
     - Any other `rule_type` -> `invalid_value`.
   - Primitive encodings inside items:
     - `string`: `len: uvarint` followed by `len` UTF-8 bytes.
     - `[]string`: `count: uvarint` followed by `count` strings.
     - `[]uint16`: `count: uvarint` followed by `count` big-endian `u16` values.

3. **Default Rule Item Type Table**:
   | Byte | Item | Wire Payload | Concord Translation / Policy |
   |---|---|---|---|
   | `0x00` | `query_type` | `[]uint16` (BE) | **`engine_unsupported`** in routing rule-sets (DNS query type not supported in Concord rule-providers). |
   | `0x01` | `network` | `[]string` (`"tcp"`, `"udp"`) | `NETWORK,TCP` / `NETWORK,UDP` |
   | `0x02` | `domain` / `domain_suffix` | Succinct domain trie (`domain.Matcher` wire format; see #4 below) | `DOMAIN,<d>` / `DOMAIN-SUFFIX,<d>` (or bare `<d>` / `+.d` in `behavior: domain`) |
   | `0x03` | `domain_keyword` | `[]string` | `DOMAIN-KEYWORD,<k>` |
   | `0x04` | `domain_regex` | `[]string` | `DOMAIN-REGEX,<r>` |
   | `0x05` | `source_ip_cidr` | Binary `IPSet` (see #5 below) | `SRC-IP-CIDR,<cidr>` |
   | `0x06` | `ip_cidr` | Binary `IPSet` (see #5 below) | `IP-CIDR,<cidr>,no-resolve` / `IP-CIDR6,<cidr>,no-resolve` (or bare `<cidr>` in `behavior: ipcidr`) |
   | `0x07` | `source_port` | `[]uint16` (BE) | `SRC-PORT,<p>` |
   | `0x08` | `source_port_range` | `[]string` (`"start:end"`) | `SRC-PORT,<start>-<end>` |
   | `0x09` | `port` | `[]uint16` (BE) | `DST-PORT,<p>` |
   | `0x0A` | `port_range` | `[]string` (`"start:end"`) | `DST-PORT,<start>-<end>` |
   | `0x0B` | `process_name` | `[]string` | `PROCESS-NAME,<n>` |
   | `0x0C` | `process_path` | `[]string` | `PROCESS-PATH,<p>` |
   | `0x0D` | `process_path_regex` | `[]string` | `PROCESS-PATH-REGEX,<r>` |
   | `0x0E` | `package_name` | `[]string` | **`engine_unsupported`** (Android-only) |
   | `0x0F` | `wifi_ssid` | `[]string` | **`engine_unsupported`** |
   | `0x10` | `wifi_bssid` | `[]string` | **`engine_unsupported`** |
   | `0x11` | `adguard_domain` (v2+) | Succinct AdGuard matcher | **`engine_unsupported`** (unless decoded cleanly; fail closed in v0.2!) |
   | `0x12`..`0x17` | v3/v4 network & interface items (`network_type`, `network_is_expensive`, `network_is_constrained`, `network_interface_address`, `default_interface_address`) | version-specific | **`engine_unsupported`** |
   | `0xFF` | Terminator | Followed by `invert: u8` | End of default rule items |

4. **Succinct Domain Trie (`0x02`) Wire Decoding**:
   - Encoded as: `version: u8` (`1`), followed by the succinct bitvector trie (`leaves` bitmap: `uvarint` count of `u64` words + big-endian `u64`s; `label_bitmaps`: `uvarint` count of `u64` words + big-endian `u64`s; `labels`: `uvarint` byte length + raw ASCII bytes).
   - Traversal reconstructs every reversed key stored in the succinct trie: keys ending with the prefix-wildcard sentinel byte (`0x00` / leading `.`) emit `domain_suffix` entries; exact keys emit `domain` entries!
   - **Honesty & Verification Note**: `crates/singbox-config/src/srs.rs` includes both the clean-room decoder AND a clean-room test fixture encoder used in unit/integration tests. Real-world interoperability against external precompiled `.srs` corpora (e.g., `SagerNet/sing-geosite`, `MetaCubeX/meta-rules-dat`) MUST be explicitly tracked in `UNVERIFIED` unless verified against real downloaded `.srs` samples during `acct2`/`acct3` testing!

5. **Binary `IPSet` (`0x05`, `0x06`) Wire Decoding**:
   - Encoded as: `version: u8` (`1`), `range_count: u64` (big-endian), followed by `range_count` inclusive `[from, to]` IP address ranges where each address is encoded as `len: uvarint` (`4` for IPv4, `16` for IPv6) followed by `len` big-endian address bytes.
   - Each inclusive range `[from, to]` is losslessly decomposed into the minimal sequence of aligned CIDR prefixes (`IpCidr` v4 or v6) using standard clean-room range-to-CIDR splitting!

6. **Translation of Decoded `.srs` Rules to Concord `rule-providers.<tag>`**:
   - If the rule-set contains ONLY single-field `domain`/`domain_suffix` rules (with `invert == false`), emit optimal Concord `behavior: domain` (`example.com`, `+.example.com`).
   - If the rule-set contains ONLY single-field `ip_cidr` rules (with `invert == false`), emit optimal Concord `behavior: ipcidr` (`1.2.3.0/24`, `2001:db8::/32`).
   - Otherwise (multi-field AND, logical rules, ports, keywords, regexes, `invert`, mixed domain+IP), emit Concord `behavior: classical` using the exact same `AND`/`OR`/`NOT` expression builder as `route.rules[]` (without target suffixes, matching Concord classical rule-provider syntax).

#### 5.8.3 Remote Rule-Set Runtime Lifecycle (`sing-box run`)
- **Offline `check`**: Validates `tag`, `format` (`"binary"` | `"source"`), `url` (`http://` or `https://` with valid host), `download_detour` (references valid outbound/endpoint/group tag if set), `update_interval` (valid Go duration `> 0`, default `24h`). Does NOT touch the network or write cache files; substitutes an empty inline provider during Concord `load_raw` dry-run.
- **Runtime `run`**:
  1. Cache path: `<directory>/cache/rule-sets/<sanitized-tag>.txt` (confined strictly inside `<directory>` using sanitized filename + short SHA-256 hash suffix to prevent path traversal or tag collisions!).
  2. Emit Concord `rule-providers.<tag>` as `type: file`, `behavior: classical`, `format: text`, `path: "cache/rule-sets/<sanitized-tag>.txt"`.
  3. On startup, if the cached `.txt` file already exists, Concord loads it immediately; otherwise write an empty placeholder file so engine startup succeeds immediately without blocking on remote servers.
  4. Spawn background sync task in `bins/sing-box`:
     - Fetches `url` (bounded to 64 MiB response, 30s timeout, honors `http://` and `https://`).
     - **Detour handling (zero-silent-bypass)**:
       - If `download_detour` is omitted or resolves to a `direct` outbound: fetch directly via HTTP/HTTPS client (`hyper` + `rustls`).
       - If `download_detour` names a proxy, endpoint, or proxy-group (`selector`/`urltest`): route the HTTP/HTTPS fetch through that exact outbound (via an internal `127.0.0.1` loopback HTTP CONNECT listener in Concord configured with `proxy: "<download_detour>"` and a per-process CSPRNG basic-auth credential — only created at runtime when non-direct `download_detour` is present). If the detoured fetch fails, log the error and retry on the next interval; **NEVER** fall back to direct!
     - Decode response (`srs::parse_srs` for `"binary"`, JSON rule-set parser for `"source"`), translate to Concord classical text lines, atomically replace `<directory>/cache/rule-sets/<sanitized-tag>.txt` (write temp + rename), and invoke `control.rule_provider_update(&tag)` so Concord hot-swaps the live rule-set in memory!
     - Re-run every `update_interval` until `SIGTERM`/`SIGINT` or `SIGHUP` reload.

### 5.9 `experimental`
Unchanged from v0.1 (`clash_api` + `cache_file`, with `external_ui_download_url`, `external_ui_download_detour`, `v2ray_api`, `store_rdrc: true`, non-empty `cache_file.path` rejected).

---

## 6. Xray-Unique Extensions Namespace
All 6 v0.1 Xray extensions remain fully supported and empirically verified in Concord:
- §6.1 VLESS Flow (`xtls-rprx-vision`, `xtls-rprx-vision-udp443`) — now supported on BOTH outbound AND VLESS server inbound!
- §6.2 TLS REALITY (`public_key`, `short_id`, `support_x25519_mlkem768`) — now supported on BOTH outbound AND `vmess`/`vless`/`trojan` server inbounds (`handshake`, `private_key`, `short_id`, `max_time_difference`)!
- §6.3 XHTTP Transport (`auto`, `stream-one`, `stream-up`, `packet-up`, `extra`, `xmux`, `downloadSettings`) — now supported on BOTH outbound AND VLESS server inbound (`xhttp-config`)!
- §6.4 VLESS Encryption / Decryption (`mlkem768x25519plus.*`) — outbound `encryption` AND server inbound `decryption`!
- §6.5 uTLS Fingerprint (`chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `360`, `qq`, `random`, `randomized`, `chrome120`, `firefox120`, `safari16`; same BoringSSL non-REALITY fidelity disclosure).
- §6.6 Multiplex (`smux`, `yamux`, `h2mux`, `padding`, `brutal`) — outbound AND server inbounds!

---

## 7. Build Matrix & Packaging Specification (v0.2.0)

### 7.1 Required 4-Binary Matrix (`~/workspace/singbox-rust/package/`)

| # | Artifact Name | Rust Target Triple | libc | Linkage | Allocator |
|---|---|---|---|---|---|
| 1 | `sing-box-v0.2.0-linux-amd64-glibc` | `x86_64-unknown-linux-gnu` | glibc | Dynamic | System glibc |
| 2 | `sing-box-v0.2.0-linux-amd64-musl` | `x86_64-unknown-linux-musl` | musl | **Fully Static** (`INTERP=0`, `NEEDED=0`) | `jemalloc` (`--features jemalloc`) |
| 3 | `sing-box-v0.2.0-linux-arm64-glibc` | `aarch64-unknown-linux-gnu` | glibc | Dynamic | System glibc |
| 4 | `sing-box-v0.2.0-linux-arm64-musl` | `aarch64-unknown-linux-musl` | musl | **Fully Static** (`INTERP=0`, `NEEDED=0`) | `jemalloc` (`--features jemalloc`, `LG_PAGE=12`) |

Plus:
- `~/workspace/singbox-rust/package/SHA256SUMS` covering all 4 v0.2.0 binaries.
- `~/workspace/singbox-rust/package/singbox-rust-v0.2.0-linux-release.tar.gz` + `.sha256` containing:
  - `singbox-rust-v0.2.0/` (directory mode `0755`, fixing v0.1 `P3-2`!)
  - `LICENSE` (full GPLv3 text), `README.md` (updated for v0.2 with explicit `UNVERIFIED` block), `SPEC.md`, `SHA256SUMS`, all 4 binaries (mode `0755`, no setuid, stripped), and `examples/` (mode `0755`).

### 7.2 Toolchain & Build Hygiene
- Same 4 cross-compiler toolchains provisioned in v0.1 (`rustc 1.100.0`, `gcc`, `x86_64-linux-musl-gcc`, `aarch64-linux-gnu-gcc`, `aarch64-linux-musl-gcc`).
- Mandatory flags: `AWS_LC_SYS_NO_JITTER_ENTROPY=1` on all targets; `--features jemalloc` + `+crt-static` on musl targets; `JEMALLOC_SYS_WITH_LG_PAGE=12` on `arm64-musl`.
- ELF verification gates identical to v0.1 (`file`, `readelf -l`, `readelf -d`, `stat -c '%a'`, `sha256sum -c`, `strings` jemalloc conf check, `tikv-jemalloc-sys` `--with-lg-page=12` build log check).

---

## 8. Acceptance Criteria & Verification Plan (v0.2)

### 8.1 Automated Unit & Integration Tests (`cargo test --offline --workspace`)
1. **Strict Error Policy & v0.1 Hardening Regression Matrix (`T1`)**:
   - All v0.1 negative JSONPath tests remain passing (updated for features now supported in v0.2, e.g., `endpoints` and `.srs` binary are now supported while unsupported types/items still fail with exact JSONPath!).
   - **All 5 v0.1 P2/P3 hardening regressions MUST fail with exit 1 and exact JSONPath**:
     - `tls.enabled: false` + `ech.enabled: true` / `utls.enabled: true` / `insecure: true` -> `conflict`
     - Shadowsocks `v2ray-plugin` unknown `plugin_opts` key (`"tls;bogus_key=123"`) -> `unsupported_value`
     - `route.rules[]` `action: "sniff"` + `domain` / `outbound` -> `conflict` / `unsupported_field`; `action: "route"` + `method` -> `conflict`
     - `dns.servers[]` `detour` on `local` / `fakeip` / `rcode://` -> `conflict`; empty `dns.rules[]` handled cleanly (never dropped)
     - `wireguard` >1 CIDR per family -> `engine_unsupported`; `peers[]` + top-level peer fields -> `conflict`
   - **v0.2 negative tests**:
     - Server inbound `transport.type == "http"` / `"httpupgrade"` -> `engine_unsupported`
     - Server inbound `vmess` `alterId: 64` -> `engine_unsupported`
     - Server inbound `hysteria2` `masquerade: { type: "string", ... }` -> `engine_unsupported`
     - Server inbound `hysteria2` `tls.ech.enabled: true` -> `engine_unsupported`
     - Server inbound `shadowtls` `detour` targeting `socks` or TLS-enabled `vmess` -> `engine_unsupported` / `conflict`
     - Outbound `shadowtls` referenced directly in `route.final` or `selector` -> `engine_unsupported`
     - Outbound `naive` with `quic_congestion_control: "bbr2"` or `tls.certificate` or `tls.alpn` -> `engine_unsupported`
     - `route.default_domain_resolver` referencing `fakeip` server or setting `disable_cache: true` -> `conflict` / `unsupported_value`
     - `route.rules[].ip_version: 5` -> `invalid_value`
     - `.srs` bad magic / version `99` / unsupported item tag (`0x0E` `package_name`) -> `invalid_value` / `unsupported_value` / `engine_unsupported`
2. **All 20 Outbounds + `endpoints[]` Parse & `build_outbound` Dry-Run Matrix (`T2`)**:
   - Every v0.1 outbound (14) + every new v0.2 outbound:
     - `anytls` (with `idle_session_*`, `min_idle_session`, `tls` + `utls` + `ech`)
     - `naive` HTTPS/H2 AND `naive` QUIC/H3 (`username`, `password`, `quic: true`, `quic_congestion_control: "bbr"`, `extra_headers`, `udp_over_tcp`)
     - `shadowtls` v2 & v3 detour-folded onto `shadowsocks`, `vless`, and `snell`
     - `mieru` (TCP single port + UDP `port_range`, `multiplexing`, `handshake_mode`)
     - `snell` (v4 with `http`/`tls` obfs, v6 with `mode`/`userkey`, and v4 with `shadowtls` detour)
     - `masque` (Cloudflare WARP IP-tunnel mode + `h3-l4proxy` mode)
     - `endpoints[]` `type: "wireguard"`
     - `endpoints[]` `type: "tailscale"`: verify schema translation into `RawConfig.mesh.tailscale` + `TAILSCALE` outbound reference succeeds in unit translation test AND `translate_and_validate` / `sing-box check` fails closed with `engine_unsupported` at `$.endpoints[0]` when `libconcord_tsnet.so` is unavailable!
3. **All 10 Server Protocol Inbounds Parse & `server::build` Dry-Run Matrix (`T3`)**:
   - Dedicated fixtures (using generated ephemeral self-signed test PEM cert/key files) for all 10 server inbounds: `anytls` (with `padding_scheme`), `hysteria2` (`up_mbps`/`down_mbps`, `salamander` obfs, `masquerade` proxy + file, `ignore_client_bandwidth`), `vmess` (WS + gRPC + TLS + plain), `vless` (Vision + REALITY + XHTTP + ML-KEM `decryption`), `trojan` (TLS + WS), `shadowsocks` (AEAD + SS-2022 multi-user), `tuic` (v5 UUID/password + `congestion_control`), `shadowtls` v3 (detour-folded onto `shadowsocks` and onto `vmess`, both with and without inner `listen_port`), `mieru` (TCP + UDP), `snell` (v4 + obfs).
   - Every fixture MUST pass `translate_and_validate`: JSON parse -> translate -> `load_raw` (`skipped.is_empty()`, `quarantined.is_empty()`) -> `concord_proxy::server::build` returns `Ok(Some(_))`.
4. **Synthetic MT3000 Production-Shape Config Check (`T4`)**:
   - Dedicated realistic fixture combining:
     - Server inbounds: `anytls` (port 12586, `padding_scheme`, PEM cert/key paths), `hysteria2` (port 45896, `salamander` obfs, `up_mbps`/`down_mbps`, `masquerade`), `vmess` WS (port 10086, `transport.type == "ws"`), plus `socks` / `mixed` local inbounds.
     - ~100 outbounds across all supported types (`vless` Vision+REALITY, `vless` XHTTP, `vmess`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`, `anytls`, `naive`, `shadowtls` detour, `mieru`, `snell`, `masque`, `wireguard`, `selector`, `urltest`, `direct`, `block`, `dns`).
     - `dns` with multiple typed/legacy servers + `route.default_domain_resolver` (both string and object forms tested).
     - `route.rules[]` including `{"action": "sniff"}`, `{"protocol": "dns", "action": "hijack-dns"}`, `{"ip_version": 6, "action": "reject"}`, `{"ip_is_private": true, "outbound": "direct"}`, local `.srs` rule-set, remote `.srs` rule-set, logical `and`/`or` rule, and trailing empty `{"action": "reject"}` match-all rule.
   - MUST pass `sing-box check -c <prod-shape.json>` with exit `0` and `{"ok": true, "errors": []}`!
5. **Clean-Room `.srs` Binary Rule-Set Fixture Tests (`T5`)**:
   - Generate minimal v1, v2, and v3 `.srs` binary fixtures via clean-room test encoder containing: exact domains + domain suffixes (succinct trie `0x02`), `domain_keyword` (`0x03`), `domain_regex` (`0x04`), IPv4 + IPv6 CIDRs (`0x06`), `source_ip_cidr` (`0x05`), ports + port ranges (`0x09`/`0x0A`), and a logical `AND`/`OR` + `invert` rule.
   - Verify round-trip decode -> Concord `rule-providers` translation (`domain`, `ipcidr`, and `classical` behaviors) -> `load_raw` PASS.
   - Verify `sing-box check` PASS on both `type: "local", format: "binary"` and `type: "remote", format: "binary"` (with `download_detour` and `update_interval`).
6. **Xray Extensions (`T6`) & CLI `version`/`format` (`T7`)**:
   - All v0.1 `T3a`–`T3e` Xray/DNS tests remain passing; `sing-box version` reports `sing-box version 0.2.0-rust` and v0.2 tags.

### 8.2 Live Local Loopback Runtime Smoke & Protocol Serve Tests (Host `x86_64`, Both `amd64-glibc` and `amd64-musl`)
7. **v0.1 Regression Smoke (`T8`)**:
   - SOCKS5 + HTTP + Mixed inbound -> Direct + Block + Clash API auth/selector switch + `SIGHUP` valid/invalid reload + `SIGTERM` clean exit (`0`).
   - Also verify `ip_version: 6` reject rule and empty `{"action": "reject"}` rule live on loopback!
8. **Loopback Server Inbound <-> Own Outbound End-to-End Serve Tests (`T9`)**:
   Using ephemeral ports on `127.0.0.1`, a local HTTP echo server, and ephemeral self-signed PEM cert/key generated in a temp dir:
   - **`T9a` VMess-WS client -> server**: Client `socks`/`http` inbound -> `vmess` WS outbound -> `vmess` WS server inbound (on `127.0.0.1:<p>`) -> `direct` -> local HTTP server -> `200 OK` + exact body match!
   - **`T9b` Hysteria2 client -> server**: Client `socks`/`http` inbound -> `hysteria2` outbound (`salamander` obfs, `tls.insecure: true`) -> `hysteria2` server inbound (`salamander` obfs, self-signed/test cert) -> `direct` -> local HTTP server -> `200 OK` + exact body match!
   - **`T9c` AnyTLS client -> server**: Client `socks`/`http` inbound -> `anytls` outbound (`tls.insecure: true`) -> `anytls` server inbound (custom `padding_scheme`, test PEM cert/key) -> `direct` -> local HTTP server -> `200 OK` + exact body match!
   - *(Optional bonus if time permits: `shadowtls` v3 detour-folded onto `shadowsocks` loopback test!)*
9. **Local & Remote `.srs` Binary Rule-Set Live Routing Test (`T10`)**:
   - **`T10a` Local `.srs`**: Config references a generated local `.srs` file containing `blocked-srs.invalid`; route matching `rule_set` -> `action: "reject"`. Verify `blocked-srs.invalid` is rejected while non-matching host returns `200 OK`.
   - **`T10b` Remote `.srs`**: Local loopback HTTP server serves the generated `.srs` binary at `http://127.0.0.1:<port>/rules.srs`. Start `sing-box run` with `type: "remote", format: "binary", url: "http://127.0.0.1:<port>/rules.srs", update_interval: "1h"`. Verify `sing-box` fetches the `.srs`, populates `<directory>/cache/rule-sets/`, reloads Concord's rule-provider, and blocks `blocked-remote-srs.invalid`!

### 8.3 Build Matrix & Provenance Integrity (`T11`)
- All 4 v0.2.0 binaries exist in `~/workspace/singbox-rust/package/` (mode `0755`, stripped, no setuid).
- `sha256sum -c SHA256SUMS` passes 4/4; release tarball `.tar.gz` (with `LICENSE`, `README.md`, `SPEC.md`, `examples/`, `0755` dir modes) passes `sha256sum -c` both outside and after extraction.
- Static musl gate (`INTERP=0`, `NEEDED=0`, embedded jemalloc conf, `LG_PAGE=12` for `arm64-musl`) and dynamic glibc gate pass 4/4.
- Both `amd64-glibc` and `amd64-musl` binaries pass live `T8`, `T9a`, `T9b`, `T9c`, `T10a`, and `T10b`.
- Concord read-only audit: `git -C ~/workspace/concord-openclash/src/concord diff` hash identical before and after implementation.

### 8.4 Explicitly Unverified Scope (MUST Be Labeled `UNVERIFIED` in `README.md`, `reports-v02/REPORT.md`, and `reports-v02/VERIFY.md`)
The following items CANNOT be proven by host-only loopback tests and MUST remain explicitly labeled **`UNVERIFIED`** until external / target hardware testing is performed:
1. **Cross-implementation wire interoperability**: Live interop between `singbox-rust` (both client outbounds AND server inbounds) and external upstream Go `sing-box` 1.12, Xray-core, Caddy/NaiveProxy, Hysteria2, TUIC, Mieru, Snell, ShadowTLS, Cloudflare WARP MASQUE, and WireGuard peers over the internet. (Note: `T9a`–`T9c` prove self-loopback Concord-client <-> Concord-server wire execution, NOT third-party Go `sing-box` / Xray interop!)
2. **Third-party precompiled `.srs` corpora**: Decoding arbitrary external `.srs` files published by upstream rule repositories (e.g., `SagerNet/sing-geosite`, `MetaCubeX/meta-rules-dat`) unless explicitly tested against real downloaded `.srs` samples and recorded with exact file hashes.
3. **Tailscale (`endpoints[]` `type: "tailscale"`)**: Runtime tailnet connectivity (blocked on `libconcord_tsnet.so` Go toolchain build; intentionally gated with explicit `engine_unsupported` error when unavailable).
4. **Physical router TUN / TProxy / Redirect / FakeIP**: Live kernel packet capture and MT3000 / NanoPi R4S production deployment with the real unredacted MT3000 configuration.
5. **Native ARM64 execution**: Running `sing-box-v0.2.0-linux-arm64-{glibc,musl}` on real `aarch64` hardware.
6. **Long-running soak / RSS & binary size**: 24h–72h memory/connection stability and OpenWrt flash size optimization (binaries remain ~34–42 MiB due to full Concord engine).

---

## 9. Addendum: `v0.2.1` — Go `sing-box-extended` XHTTP Drop-In Compatibility

> Full specification: [`reports-v021/SPEC-v021.md`](reports-v021/SPEC-v021.md)

### 9.1 Motivation & Scope
Hermes field migration of Go `sing-box-extended` configs against `v0.2.0` found `sing-box check` rejecting top-level `snake_case` XHTTP transport fields (`x_padding_bytes`, `sc_max_each_post_bytes`, `sc_min_posts_interval_ms`) as `unknown_field` (deleting them yielded 13/13 PASS), while other configs use the `extra` `camelCase` wrapper (`extra.xPaddingBytes`, `extra.scMaxEachPostBytes`, `extra.scMinPostsIntervalMs`). `v0.2.1` makes both forms pass `check` and execute **unchanged** on both client outbounds (`vless`, `vmess`, `trojan`) and server inbounds (`vless`), backed by Concord's existing XHTTP wire implementation (Concord remains read-only).

### 9.2 Supported Fields, Bounds, Precedence & Runtime Semantics
- **Dual-form acceptance**: Accept top-level `snake_case` AND `transport.extra` `camelCase` on both outbound (`parse_xhttp`) and VLESS server inbound (`parse_server_xhttp`):
  - `x_padding_bytes` / `extra.xPaddingBytes` -> Concord `x-padding-bytes` (default `"100-1000"`). Client applies random padding in `[min, max]` to every request in all modes (`request.rs:138-163`); server enforces incoming request padding in `[min, max]` (`dispatch.rs:154-162`, `400 Bad Request` on mismatch) and emits response + keepalive padding (`parse.rs:537-563`, `dispatch.rs:395-429`). Bounds: `0 <= min <= max <= 1_048_576` on outbound; `0 <= min <= max <= 1_048_576` with `max >= 1` on server inbound.
  - `sc_max_each_post_bytes` / `extra.scMaxEachPostBytes` -> Concord `sc-max-each-post-bytes` (default `"1000000"`). Client enforces `<= max_bytes` per `packet-up` POST (`mod.rs:282`, `packet_up.rs:179-188`); server enforces `<= max` across header/cookie/body payload (`parse.rs:463-499`, `dispatch.rs:102-104,215-221`, `413 Payload Too Large`). Bounds: `1 <= min <= max <= 2_147_483_647` (`min >= 1` prevents `0`-byte chunk stall).
  - `sc_min_posts_interval_ms` / `extra.scMinPostsIntervalMs` -> Concord `sc-min-posts-interval-ms` on outbound (default `"30"` ms). Client sleeps `interval.rand()` ms between consecutive `packet-up` POSTs (`packet_up.rs:112-126`, cancelled on shutdown to flush). On VLESS server inbound, validated identically as a client-only pacing parameter, omitted from Concord `xhttp-config`, and logged as an informational notice in `TranslatedConfig.notices`. Bounds: `0 <= min <= max <= 2_147_483_647` with `max >= 1`.
- **Value types**: JSON non-negative integer (`256`), single-integer string (`"256"`), inclusive range string (`"100-1000"`), or absent/`null`/`""` (retains unchanged Concord defaults). Invalid types, negative values, inverted ranges, or out-of-bounds values fail with `invalid_value` at the exact field JSONPath.
- **Dual-form conflict policy**: Validate both forms independently; identical normalized ranges pass (deduplicated); differing normalized ranges fail closed with `conflict` at `$.<scope>.transport.extra.<camelKey>` (matching `transport.headers` vs `transport.extra.headers`).

### 9.3 Acceptance & Packaging (`0.2.1`)
- **Tests**: `check` PASS with top-level `snake_case` (inbound + outbound) and `extra` `camelCase` wrapper; invalid-value JSONPath & conflict & absent-default regressions; wire-level unit tests verifying padding length in range, `packet-up` POST chunks `<= sc_max_each_post_bytes` (plus server `400`/`413`), and timing-tolerant `sc_min_posts_interval_ms` pacing; live loopback VLESS-XHTTP client -> server multi-chunk data transfer.
- **Release bump & artifacts**: Bump version to `0.2.1` (`Cargo.toml`, `sing-box version 0.2.1-rust`, `rule_set_sync.rs`, `README.md`, `scripts/*`), build all 4 binaries `package/sing-box-v0.2.1-linux-{amd64,arm64}-{glibc,musl}` + `SHA256SUMS` + `package/singbox-rust-v0.2.1-linux-release.tar.gz` (`.sha256`).

---

## 10. Addendum: `v0.2.2` — OpenVPN Outbound

`v0.2.2` adds outbound type #21, `openvpn`, translating clean-room sing-box-style JSON
(no upstream Go `sing-box` OpenVPN outbound exists) onto Concord's existing OpenVPN
client (`crates/config/src/proxy/openvpn.rs` `OpenVpnOpts`, read-only). Concord target:
`proxies` (`type: openvpn`).

| Field | Type | Required | Concord mapping / validation |
|---|---|---|---|
| `server` / `server_port` | string / u16 | yes | `server` / `port`; blank server -> `missing_required_field`; server must be an IP literal (bracketed IPv6 normalized) or RFC 1123 hostname, else `invalid_value`; port 0 rejected |
| `proto` | `"udp"` (default) \| `"tcp"` | no | `proto` (case-insensitive); other -> `invalid_value` |
| `cipher`, `data_ciphers`, `data_ciphers_fallback` | string / string[] (`:`-joined entries split) | no | `cipher`, `data-ciphers`, `data-ciphers-fallback`; upper-cased, `AES-CBC` -> `AES-128-CBC`; enum `AES-128/192/256-GCM`, `AES-128/192/256-CBC`, `CHACHA20-POLY1305`, other -> `invalid_value` at `data_ciphers[j]`; explicitly empty `data_ciphers` -> `invalid_value` (never silently defaulted) |
| `auth` | string | no | `auth`; enum `SHA1` (`SHA-1` normalized, legacy notice), `SHA256` (default, emitted explicitly), `SHA384`, `SHA512`; `MD5` -> `unsupported_value` |
| `ca` / `ca_path` | PEM text / path | yes (one) | `ca`; both -> `conflict`, neither -> `missing_required_field`; exactly one `CERTIFICATE` block required (multi-root bundle -> `invalid_value` at the source field); `_path` read+inlined at translation (relative to the `-D` working directory and confined to it; absolute allowed with an outside-`-D` notice, see below) |
| `certificate`/`certificate_path`, `key`/`key_path` | PEM / path | pair, or `username` | `cert`, `key`; one without the other -> `missing_required_field`; neither cert pair nor `username` -> `missing_required_field` at `username` |
| `username` / `password` | string | see above | `username` / `password`; CR/LF/NUL rejected, each at most 256 bytes |
| `tls_auth`/`tls_auth_path`, `tls_crypt`/`tls_crypt_path`, `tls_crypt_v2`/`tls_crypt_v2_path` | static-key text / path | no | `tls-auth`, `tls-crypt`, `tls-crypt-v2`; more than one wrap mode -> `conflict` |
| `key_direction` | `0` \| `1` (int or string) | no | `key-direction` (string); other -> `invalid_value`; without `tls_auth` -> `conflict` |
| `comp_lzo` | bool | no | `comp-lzo: "yes"` when true (engine/mihomo string form); with CBC policy -> `conflict`, with AEAD -> notice |
| `ping`, `ping_restart`, `tran_window`, `handshake_timeout` | seconds or duration string | no | `ping`, `ping-restart`, `tran-window`, `handshake-timeout` |
| `mtu` | u32 `1280..=65495` | no | `mtu` (engine range, default 1500; out of range -> `invalid_value`, no silent clamping) |
| `remote_dns_resolve`, `dns` | bool, string[] | no | `remote-dns-resolve`, `dns`; consistency enforced (true requires non-empty `dns`, `dns` requires true); entries IP literal / `IP:port` / `[IPv6]:port` / `udp://` / `tcp://`, bare IPv6 accepted, duplicates and port 0 rejected at `dns[j]`, at most 8 |
| `peer_info` | string map | no | `peer-info`; keys `[A-Za-z0-9_]{1,64}`, reserved `IV_PROTO`/`IV_CIPHERS`/`IV_LZO`/`IV_VER` refused, values printable without CR/LF/NUL/`=` (max 255), at most 32 entries; array values joined with `", "` |
| `congestion_controller` | `cubic`\|`reno`\|`bbr` | no | `ip-stack.congestion-controller` (engine `bbr3` silent fallback to cubic intentionally not exposed) |

Common dialer fields (`detour`, `bind_interface`, `routing_mark`, `tcp_fast_open`,
`tcp_multi_path`, `domain_strategy`, `domain_resolver`) apply as on other protocol
outbounds; `detour` through `shadowtls` is `engine_unsupported` (not foldable).
`multiplex` -> `unsupported_field`; `network` is unknown (`proto` selects transport,
mirroring `masque`). mihomo aliases `port`/`cert` are not accepted (`unknown_field`):
this frontend's convention is `server_port`/`certificate` on every outbound.
Unknown fields fail via `ObjectCursor`; the translated node still passes Concord
`load_raw` + `build_outbound` dry-run (CA/cert/key/static-key parsing) during `check`.
Example: `examples/openvpn.json`. Version bump `0.2.2` (`Cargo.toml`, `sing-box
version 0.2.2-rust` + `with_openvpn` tag, `rule_set_sync.rs`, `README.md`, `scripts/*`).

Hermes spec-review mitigations applied in the frontend (`reports-v022/hermes-spec.md`)
and the follow-up code review (`reports-v022/hermes-review.md`, P0=0/P1=3/P2=7/P3=6,
all reworked; per-finding disposition in `reports-v022/REPORT.md`):
explicit AEAD cipher-policy defaults + `cipher == data_ciphers[0]` + CBC-only-when-explicit
(notice) + AEAD in-policy fallback only + explicitly-empty `data_ciphers` rejected
(P0-1/P2-R8); `remote_dns_resolve`/`dns` consistency, IP-literal DNS grammar (bare
IPv6, duplicates/port-0 rejected), local-DNS notice, `route.final`-omitted
DIRECT-first bypass notice (P0-2/P2-R4/R7); notices are non-silent — `check` stderr,
`check --json` `warnings` array (alias `notices`), `run` startup/reload stderr, exit
code unchanged (P1-R1); `_path` policy (P1-R2): relative paths canonicalized and
confined to the canonical `-D` working directory for OpenVPN and TLS
`certificate_path` alike (`..`/symlink escape rejected), absolute paths allowed as an
explicit config-text choice (upstream sing-box/mihomo convention) with a notice when
an OpenVPN `*_path` resolves outside `-D`, regular-file + 1 MiB cap validated on the
opened fd (no metadata/read TOCTOU, FIFO cannot hang `check`); threat model: config
author trusted for inlinable material, downloaded configs must not silently read
outside `-D` and absolute reads are non-silent, contents never echoed in diagnostics.
Single-CA pinning (exactly one CERTIFICATE block) + CA-only/no-hostname-binding-on-any-chain
notice (P1-R3); generic engine-validation diagnostic for openvpn + expanded sentinel
secret-hygiene tests incl. CLI stdout/stderr/JSON (P1-3/P2-R10); `peer_info`/credential
injection rejection incl. reserved `IV_VER`, credential 256-byte bounds, RFC 1123/IP
`server` validation (P2-1/P2-R9/P3-R15); `auth` MD5 refused, SHA1 notice,
`comp_lzo`+CBC conflict / +AEAD notice (P2-R6); `mtu` `1280..=65495` engine range
(P2-3/P3-R11); `tls_crypt_v2` full PEM structure (one labelled block, base64 body
>256 bytes) at the exact source field (P3-R13/R14); `tls_auth` without
`key_direction` slot-0 notice (P2-5). `sing-box format` preserves secrets in place
by design (re-indent only, no redaction).
Runtime acceptance against a real OpenVPN 2.6.19 server (v3/v1 cert auth,
username/password, wrong-CA/tunnel-down fail-closed no-leak, remote DNS over the
tunnel; fixture `reports-v022/acceptance/`) covers the P2-R5 runtime rows feasible
in this sandbox. Engine-boundary (not frontend, concord read-only): pushed-option
application, v1-cert verifier internals, `proto udp` wire interop — see README
UNVERIFIED.

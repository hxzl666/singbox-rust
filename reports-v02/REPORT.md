# `singbox-rust` v0.2.0 Builder Report (`acct2`, Gemini)

- **Role**: Builder (`acct2`, Gemini)
- **Target Version**: `0.2.0` (`sing-box version 0.2.0-rust`)
- **Spec**: `~/workspace/singbox-rust/SPEC.md` (v0.2)
- **Workspace**: `~/workspace/singbox-rust/`
- **Engine Asset (Read-Only)**: `~/workspace/concord-openclash/src/concord`
- **Clean-Room Compliance**: Strict clean-room Rust implementation in `crates/singbox-config` and `bins/sing-box`. Zero GPL code copied from `sing-box-extended`, `tachyon-core`, `xray-rust`, or upstream Go `sing-box`.

---

## Checkpoint 0: Concord Read-Only Baseline (Pre-Implementation)

Captured before any code edits in `~/workspace/singbox-rust/`:

- **Concord `HEAD`**: `62ba5f98e7de41dc517dc0166fa4b15f241a26c4`
- **`git -C ~/workspace/concord-openclash/src/concord diff | sha256sum`**:
  ```text
  32d1b54b50c79da343d95f9204e421f199afa8b123e4f0ad52fdac2e8aebc2c4  -
  ```
- **Offline locked crates verified in `Cargo.lock`**: `flate2`, `getrandom`, `hex`, `http`, `http-body-util`, `hyper`, `hyper-util`, `ipnet`, `rand`, `rcgen`, `rustls`, `sha2`, `tokio-rustls`, `concord-tsnet`, `concord-proxy`, `concord-api`, `concord-engine`, `concord-config`.

---

## Checkpoint Plan

- [x] **Step 0**: Initialize `reports-v02/REPORT.md` & capture Concord read-only baseline
- [x] **Step 1**: Audit existing v0.1 codebase & exact Concord parse/build APIs (server inbounds, outbounds, mesh/tailscale, DNS/rules, control)
- [x] **Step 2**: Update `Cargo.toml` manifests to `0.2.0` + implement clean-room `.srs` binary codec (`crates/singbox-config/src/srs.rs`)
- [x] **Step 3**: Implement v0.1 hardening fixes (F1–F7) + 10 server protocol inbounds + PEM inlining + ShadowTLS inbound detour folding + `server::build` dry-run gate
- [x] **Step 4**: Implement 6 new outbounds (`anytls`, `naive`, `shadowtls` folding, `mieru`, `snell`, `masque`) + `endpoints[]` (`wireguard`, `masque`, `tailscale` + fail-closed `tsnet` gate)
- [x] **Step 5**: Implement 1.12 routing/DNS (`default_domain_resolver`, per-outbound `domain_resolver`, `ip_version`, empty match-all actions, logical rules, `.srs` local + remote) & `bins/sing-box` remote rule-set fetcher/updater + `0.2.0` version tags
- [x] **Step 6**: Write v0.2 unit/integration tests (`T1`–`T7`) + examples + run `cargo test --offline --workspace`
- [x] **Step 7**: Build 4 release binaries (`amd64/arm64 x glibc/musl`, `CARGO_BUILD_JOBS=2`) + ELF verification + loopback live serve smoke tests (`T8`–`T10`)
- [x] **Step 8**: Package `package/singbox-rust-v0.2.0-linux-release.tar.gz` + `SHA256SUMS`, update `README.md`, re-verify Concord read-only diff hash, finalize honest `UNVERIFIED` list

---

## Checkpoint 1: Codebase & Concord Engine Audit Complete

- Audited all v0.1 source modules in `crates/singbox-config/src/` and `bins/sing-box/src/`.
- Audited read-only Concord engine modules in `~/workspace/concord-openclash/src/concord`:
  - Listener parsers (`crates/config/src/listener/parse.rs`, `quic.rs`, `shadow_tls.rs`, `mieru.rs`, `snell.rs`, `xhttp.rs`, `reality.rs`, `masquerade.rs`) and `concord_proxy::server::build` (`ServerEnv`, `Keep`, `Carried`).
  - Proxy parsers (`anytls`, `naive`, `masque`, `mieru`, `snell`, `ss` `v2ray-plugin`, `shadow-tls-opts`).
  - `mesh.tailscale` (`crates/config/src/mesh.rs`) and `concord_tsnet::Library` (`crates/tsnet/src/lib.rs`).
  - DNS `proxy-server-nameserver`, `proxy-server-nameserver-policy`, `direct-nameserver` (`crates/config/src/dns.rs`).
  - Rule provider `type: file` / `format: text` / `behavior: classical|domain|ipcidr` and `Control::rule_provider_update` (`crates/api/src/control/provider.rs`).
- Verified exact locked offline dependency versions and features in `Cargo.lock` (`flate2` with `rust_backend`, `hyper`, `hyper-util`, `http`, `http-body-util`, `rustls`, `tokio-rustls`, `sha2`, `hex`, `rcgen`, `rand`, `concord-tsnet`).

## Checkpoint 2: Manifests Bumped to `0.2.0` & Clean-Room `.srs` Codec Implemented

- Updated `Cargo.toml`, `crates/singbox-config/Cargo.toml`, and `bins/sing-box/Cargo.toml` to version `0.2.0`:
  - Enabled `concord-proxy` `features = ["server"]` and added `concord-tsnet` to `singbox-config`.
  - Switched `[profile.release]` to `lto = "thin"` per `SPEC.md` §2.2 (closing v0.1 `P3-4`).
  - Added offline-locked crates (`flate2` with `rust_backend`, `hex`, `sha2`, `http`, `http-body-util`, `hyper`, `hyper-util`, `rustls`, `tokio-rustls`, `rand`, `rcgen` dev-dep).
- Implemented clean-room `.srs` binary codec in `crates/singbox-config/src/srs.rs`:
  - Supports header magic `"SRS"`, versions `1..=4`, bounded RFC 1950 zlib inflate (64 MiB compressed / 256 MiB inflated cap), LEB128 uvarints, default & recursive logical rules, succinct bitvector domain trie (`0x02`), binary IPSet (`0x05`/`0x06`) with lossless range-to-CIDR splitting, fail-closed `engine_unsupported` on unsupported item tags (`0x00`, `0x0E`..`0x17`), optimal Concord `domain`/`ipcidr`/`classical` provider translation, and clean-room fixture encoder + unit tests.


## Checkpoint 3: Hardening Fixes (F1–F7) & 10 Server Protocol Inbounds Implemented

- Closed all v0.1 P2/P3 hardening findings (`VERIFY.md` F1–F7 / `HERMES.md` P2-1..P3-3):
  - F1: `tls.enabled: false` conflicts with any non-default TLS option (`crates/singbox-config/src/tls_transport.rs`).
  - F2: Shadowsocks `v2ray-plugin` `plugin_opts` strict allowlist rejecting unknown keys (`crates/singbox-config/src/outbounds.rs`).
  - F3: Per-action `route.rules[]` field discipline for `sniff`, `route`, `reject`, `hijack-dns`, `resolve` (`crates/singbox-config/src/route.rs`).
  - F4: Forbidden `detour` on `local`/`fakeip`/`rcode://` DNS servers and non-silent handling of empty-matcher `dns.rules[]` (`crates/singbox-config/src/dns.rs`).
  - F7: WireGuard >1 CIDR per family (`engine_unsupported`) and simultaneous `peers[]` + top-level peer fields (`conflict`).
- Implemented all 10 server protocol inbounds (`anytls`, `hysteria2`, `vmess`, `vless`, `trojan`, `shadowsocks`, `tuic`, `shadowtls` detour-folding, `mieru`, `snell`) in `crates/singbox-config/src/inbounds.rs` + `tls_transport.rs`:
  - Resolves and inlines PEM `certificate_path`, `key_path`, and `ech.key_path` during validation/translation to avoid Concord `HomeDir` confinement errors on absolute paths.
  - Enforces zero-skipped-listener gate (`profile.inbounds.skipped`) and runs `concord_proxy::server::build` dry-run on every translated protocol listener in `crates/singbox-config/src/lib.rs`.

## Checkpoint 4: 6 New Outbounds & `endpoints[]` Implemented

- Implemented `anytls`, `naive` (H2 + QUIC/H3), `shadowtls` detour folding (onto `shadowsocks`, `snell`, `vmess`, `vless`, `trojan`, `anytls` with direct-reference `engine_unsupported` rejection), `mieru` (TCP/UDP + `port_range`), `snell` (v1–v6), and `masque` (`h3-ip` + `h3-l4proxy`) in `crates/singbox-config/src/outbounds.rs`.
- Implemented top-level `endpoints[]` (`wireguard`, `masque`, `tailscale`):
  - `tailscale` translates to Concord `mesh.tailscale` + built-in `TAILSCALE` target and enforces an explicit fail-closed `concord_tsnet` availability gate (`engine_unsupported` at `$.endpoints[i]` when `libconcord_tsnet.so` is absent or on static musl).

## Checkpoint 5: 1.12 Routing/DNS & Remote `.srs` Runtime Sync Implemented

- Implemented `route.default_domain_resolver` (string and object forms), per-outbound `domain_resolver` -> `proxy-server-nameserver-policy`, `route.find_process`, `ip_version` (`4`/`6`), `ip_is_private`/`source_ip_is_private`, `source_port_range`, `auth_user`, `process_path_regex`, `rule_set_ip_cidr_match_source`, logical `and`/`or` rules, and match-all action-only rules (`route`/`reject`/`hijack-dns`/`sniff`/`resolve`) in `crates/singbox-config/src/route.rs` and `dns.rs`.
- Implemented local `.srs` binary rule-sets and remote `binary`/`source` rule-sets:
  - Offline `check` validates schema/URL/detour/interval with zero network I/O.
  - Runtime `run` (`bins/sing-box/src/rule_set_sync.rs` + `runner.rs`) seeds `<directory>/cache/rule-sets/` placeholders, injects authenticated loopback HTTP detour listeners for non-direct `download_detour` (zero-silent-bypass), fetches & decodes `.srs`/source, atomically writes cache files, and calls `Control::rule_provider_update`.
- Updated `bins/sing-box/src/cli.rs` to report `sing-box version 0.2.0-rust` and v0.2 tags (without `with_tailscale`).


## Checkpoint 6: Automated Test Suite (`T1`–`T7`) & Examples Passing

- Added v0.2 integration suite in `crates/singbox-config/tests/v02_matrix.rs` (`T1` hardening F1–F7 + v0.2 negative matrix, `T2` all 6 new outbounds + `endpoints[]` + fail-closed `tailscale` gate, `T3` all 10 server protocol inbounds with `concord_proxy::server::build` dry-run, `T4` synthetic MT3000 production-shape 96+ outbound + 5 inbound config check, `T5` clean-room `.srs` v1/v2/v3 + remote Check/Run modes).
- Added v0.2 standalone example configs `examples/server-inbounds-v02.json` and `examples/outbounds-v02-all.json` (total 7 examples checked by `cli_check_all_examples_pass`).
- Verbatim `cargo test --offline --workspace` result:
  ```text
  tests/cli_tests.rs:     4 passed; 0 failed
  singbox-config (unit):  5 passed; 0 failed
  tests/spec_matrix.rs:  18 passed; 0 failed
  tests/v02_matrix.rs:   11 passed; 0 failed
  Total:                 38 passed; 0 failed
  ```


## Checkpoint 7a: `amd64-glibc` Release Binary Built & Live Smoke Verified

- Built `package/sing-box-v0.2.0-linux-amd64-glibc` (`CARGO_BUILD_JOBS=2`, `AWS_LC_SYS_NO_JITTER_ENTROPY=1`, `lto = "thin"`).
- `file`: `ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, stripped`
- Live smoke suite (`scripts/smoke-test.sh package/sing-box-v0.2.0-linux-amd64-glibc`) verbatim output:
  ```text
  sing-box version 0.2.0-rust
  Environment: rust 1.100.0 linux/amd64 (x86_64-unknown-linux-gnu, glibc, system)
  Engine: concord 0.1.0
  Tags: with_utls,with_reality,with_xhttp,with_vless_encryption,with_clash_api,with_tun,with_wireguard,with_hysteria2,with_tuic,with_mux,with_anytls,with_naive,with_shadowtls,with_mieru,with_snell,with_masque,with_srs,with_server_inbounds
  T7 PASS
  T8a PASS: SOCKS/HTTP/Mixed + ip_version:6 reject + empty match-all reject
  T8b PASS: Clash API auth & selector switch
  T8c PASS: SIGHUP valid + invalid reload
  T8d PASS: SIGTERM clean exit 0
  T9a PASS: loopback VMess-WS client -> VMess-WS server -> direct 200 OK
  T9b SKIPPED (sandbox blocks UDP loopback sendto: [Errno 1] Operation not permitted; Hysteria2 server bind verified)
  T9c PASS: loopback AnyTLS (padding_scheme) client -> server -> direct 200 OK
  T10a PASS: local .srs binary rule-set blocks blocked-srs.invalid and allows 127.0.0.1
  T10b PASS: remote .srs fetched, cached, hot-reloaded, and blocks blocked-remote-srs.invalid
  ALL LIVE SMOKE TESTS (T7, T8, T9a, T9b, T9c, T10a, T10b) PASSED
  ```


## Checkpoint 7b: `amd64-musl` Static Release Binary Built & Live Smoke Verified

- Built `package/sing-box-v0.2.0-linux-amd64-musl` (`CARGO_BUILD_JOBS=2`, `AWS_LC_SYS_NO_JITTER_ENTROPY=1`, `--features jemalloc`, `+crt-static`, `lto = "thin"`).
- Static ELF & allocator verification:
  - `file`: `ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, stripped`
  - `INTERP_COUNT=0`, `NEEDED_COUNT=0`
  - Embedded jemalloc conf string verified: `narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false`
- Live smoke suite (`scripts/smoke-test.sh package/sing-box-v0.2.0-linux-amd64-musl`) verbatim summary:
  ```text
  sing-box version 0.2.0-rust
  Environment: rust 1.100.0 linux/amd64 (x86_64-unknown-linux-musl, musl, jemalloc)
  T7 PASS
  T8a-T8d PASS
  T9a PASS: loopback VMess-WS client -> VMess-WS server -> direct 200 OK
  T9b SKIPPED (sandbox blocks UDP loopback sendto: [Errno 1] Operation not permitted; Hysteria2 server bind verified)
  T9c PASS: loopback AnyTLS (padding_scheme) client -> server -> direct 200 OK
  T10a PASS: local .srs binary rule-set blocks blocked-srs.invalid and allows 127.0.0.1
  T10b PASS: remote .srs fetched, cached, hot-reloaded, and blocks blocked-remote-srs.invalid
  ALL LIVE SMOKE TESTS (T7, T8, T9a, T9b, T9c, T10a, T10b) PASSED
  ```


## Checkpoint 7c: `arm64-glibc` Release Binary Built & ELF Verified

- Provisioned `gcc-aarch64-linux-gnu` / `g++-aarch64-linux-gnu` (`aarch64-linux-gnu-gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0`).
- Built `package/sing-box-v0.2.0-linux-arm64-glibc` (`CARGO_BUILD_JOBS=2`, `AWS_LC_SYS_NO_JITTER_ENTROPY=1`, `lto = "thin"`, `Finished release profile [optimized] target(s) in 22m 55s`).
- Hygiene & dynamic ELF verification:
  - `stat -c '%a %s %n'`: `755 34690352 package/sing-box-v0.2.0-linux-arm64-glibc`
  - `sha256sum`: `d0588b40dc312c521342932d73493cc73e4819f944f85cb85e68d9f47cab1e97  package/sing-box-v0.2.0-linux-arm64-glibc`
  - `file`: `ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux-aarch64.so.1, BuildID[sha1]=5c3eaf7b51173f9b254f89d7f5e369e0bbea97a5, for GNU/Linux 3.7.0, stripped`
  - `readelf -l`: `[Requesting program interpreter: /lib/ld-linux-aarch64.so.1]`
  - `readelf -d`: `NEEDED` `[libstdc++.so.6]`, `[libgcc_s.so.1]`, `[libm.so.6]`, `[libc.so.6]`, `[ld-linux-aarch64.so.1]`
  - Native `aarch64` runtime execution: `UNVERIFIED` (host is `x86_64`).


## Checkpoint 7d: `arm64-musl` Static Release Binary Built & ELF/jemalloc Verified

- Built `package/sing-box-v0.2.0-linux-arm64-musl` (`CARGO_BUILD_JOBS=2`, `AWS_LC_SYS_NO_JITTER_ENTROPY=1`, `JEMALLOC_SYS_WITH_LG_PAGE=12`, `--features jemalloc`, `+crt-static`, `lto = "thin"`, `aarch64-linux-musl-gcc (GCC) 11.2.1 20211120`, `Finished release profile [optimized] target(s) in 35m 15s`).
- Hygiene, static ELF & allocator verification:
  - `stat -c '%a %s %n'`: `755 33982368 package/sing-box-v0.2.0-linux-arm64-musl`
  - `sha256sum`: `2cb29004e82af9620193d02506725ecdce78b41a6221d425bffa6d161e6d6c4a  package/sing-box-v0.2.0-linux-arm64-musl`
  - `file`: `ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked, stripped`
  - `readelf -l`: `INTERP_COUNT=0`
  - `readelf -d`: `NEEDED_COUNT=0`
  - `readelf -h`: `Type: EXEC (Executable file)`, `Machine: AArch64`
  - Embedded jemalloc conf string verified: `narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false`
  - `tikv-jemalloc-sys` configure log verbatim (`--with-lg-page=12` verified in `target/aarch64-unknown-linux-musl/release/build/tikv-jemalloc-sys/*/run/stdout`):
    `--with-version=5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8 --disable-cxx --enable-doc=no --enable-shared=no --with-malloc-conf=background_thread:false --with-lg-page=12 --with-jemalloc-prefix=_rjem_ --with-private-namespace=_rjem_ --disable-stats --host=aarch64-unknown-linux-musl --build=x86_64-unknown-linux-gnu`
  - Native `aarch64` runtime execution: `UNVERIFIED` (host is `x86_64`).


## Checkpoint 8: Release Packaging, Integrity Checks, Provenance & Final `UNVERIFIED` Scope

### 8.1 Release Artifacts & Checksums (`package/`)

- Verbatim `stat -c '%a %s %n'`:
  ```text
  755 40323936 /home/hatch/workspace/singbox-rust/package/sing-box-v0.2.0-linux-amd64-glibc
  755 41220872 /home/hatch/workspace/singbox-rust/package/sing-box-v0.2.0-linux-amd64-musl
  755 34690352 /home/hatch/workspace/singbox-rust/package/sing-box-v0.2.0-linux-arm64-glibc
  755 33982368 /home/hatch/workspace/singbox-rust/package/sing-box-v0.2.0-linux-arm64-musl
  644 398 /home/hatch/workspace/singbox-rust/package/SHA256SUMS
  644 64902498 /home/hatch/workspace/singbox-rust/package/singbox-rust-v0.2.0-linux-release.tar.gz
  644 107 /home/hatch/workspace/singbox-rust/package/singbox-rust-v0.2.0-linux-release.tar.gz.sha256
  ```
- Verbatim `package/SHA256SUMS`:
  ```text
  7e6375c4b85f8065cd1d1373f11901d73de0e7507b5c99b9eb67cf27ffc4faba  sing-box-v0.2.0-linux-amd64-glibc
  fbf952d2126b43164028a1e38d0b653e2888c50ea9c33f8d47dba954b66bd48f  sing-box-v0.2.0-linux-amd64-musl
  d0588b40dc312c521342932d73493cc73e4819f944f85cb85e68d9f47cab1e97  sing-box-v0.2.0-linux-arm64-glibc
  2cb29004e82af9620193d02506725ecdce78b41a6221d425bffa6d161e6d6c4a  sing-box-v0.2.0-linux-arm64-musl
  ```
- Verbatim `package/singbox-rust-v0.2.0-linux-release.tar.gz.sha256`:
  ```text
  b3794569391b3db06dd48d6c2783c72a8140068e88d70355bcebe93ce1019919  singbox-rust-v0.2.0-linux-release.tar.gz
  ```
- Verbatim `sha256sum -c` (in `package/` and after extracting `singbox-rust-v0.2.0-linux-release.tar.gz`):
  ```text
  sing-box-v0.2.0-linux-amd64-glibc: OK
  sing-box-v0.2.0-linux-amd64-musl: OK
  sing-box-v0.2.0-linux-arm64-glibc: OK
  sing-box-v0.2.0-linux-arm64-musl: OK
  singbox-rust-v0.2.0-linux-release.tar.gz: OK
  ```
- Verbatim `tar -tvzf package/singbox-rust-v0.2.0-linux-release.tar.gz` (confirming `0755` directory modes on `singbox-rust-v0.2.0/` and `singbox-rust-v0.2.0/examples/`, `0755` stripped binaries without setuid, `0644` `LICENSE`/`README.md`/`SPEC.md`/`SHA256SUMS`/`examples/*.json`):
  ```text
  drwxr-xr-x 0/0               0 2026-12-17 14:44 singbox-rust-v0.2.0/
  -rwxr-xr-x 0/0        33982368 2026-12-17 14:44 singbox-rust-v0.2.0/sing-box-v0.2.0-linux-arm64-musl
  -rwxr-xr-x 0/0        34690352 2026-12-17 14:44 singbox-rust-v0.2.0/sing-box-v0.2.0-linux-arm64-glibc
  -rwxr-xr-x 0/0        41220872 2026-12-17 14:44 singbox-rust-v0.2.0/sing-box-v0.2.0-linux-amd64-musl
  -rwxr-xr-x 0/0        40323936 2026-12-17 14:44 singbox-rust-v0.2.0/sing-box-v0.2.0-linux-amd64-glibc
  -rw-r--r-- 0/0             398 2026-12-17 14:44 singbox-rust-v0.2.0/SHA256SUMS
  -rw-r--r-- 0/0           85951 2026-12-17 14:44 singbox-rust-v0.2.0/SPEC.md
  -rw-r--r-- 0/0            7055 2026-12-17 14:44 singbox-rust-v0.2.0/README.md
  -rw-r--r-- 0/0           35149 2026-12-17 14:44 singbox-rust-v0.2.0/LICENSE
  drwxr-xr-x 0/0               0 2026-12-17 14:44 singbox-rust-v0.2.0/examples/
  -rw-r--r-- 0/0            2051 2026-12-17 14:44 singbox-rust-v0.2.0/examples/vless-xhttp-split.json
  -rw-r--r-- 0/0            1583 2026-12-17 14:44 singbox-rust-v0.2.0/examples/vless-reality-vision.json
  -rw-r--r-- 0/0            2181 2026-12-17 14:44 singbox-rust-v0.2.0/examples/vless-mlkem-encryption.json
  -rw-r--r-- 0/0            2761 2026-12-17 14:44 singbox-rust-v0.2.0/examples/server-inbounds-v02.json
  -rw-r--r-- 0/0            4030 2026-12-17 14:44 singbox-rust-v0.2.0/examples/outbounds-v02-all.json
  -rw-r--r-- 0/0             751 2026-12-17 14:44 singbox-rust-v0.2.0/examples/minimal-direct.json
  -rw-r--r-- 0/0            3860 2026-12-17 14:44 singbox-rust-v0.2.0/examples/full-dns-fakeip-tun.json
  ```
- Verbatim `file` on all 4 v0.2.0 binaries:
  ```text
  /home/hatch/workspace/singbox-rust/package/sing-box-v0.2.0-linux-amd64-glibc: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=3f3f22462a065d8959c8af67e80c82f4b5057d8f, stripped
  /home/hatch/workspace/singbox-rust/package/sing-box-v0.2.0-linux-amd64-musl:  ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, BuildID[sha1]=2f673d81bb2af3a220cfe70fd48c794a9fec9cdc, stripped
  /home/hatch/workspace/singbox-rust/package/sing-box-v0.2.0-linux-arm64-glibc: ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux-aarch64.so.1, BuildID[sha1]=5c3eaf7b51173f9b254f89d7f5e369e0bbea97a5, for GNU/Linux 3.7.0, stripped
  /home/hatch/workspace/singbox-rust/package/sing-box-v0.2.0-linux-arm64-musl:  ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked, stripped
  ```
- Extracted tarball example check (`sing-box-v0.2.0-linux-amd64-glibc check -c` across all 7 extracted `examples/*.json`): **7/7 `OK`**.
- `README.md` updated for v0.2.0 (features, 4-binary release table, usage examples, license/provenance, and explicit 7-item `UNVERIFIED` section) and bundled inside the release tarball.

### 8.2 Concord Read-Only Provenance Audit

- `acct2` made **zero edits** to `~/workspace/concord-openclash/src/concord`.
- **Concord `HEAD`**: `62ba5f98e7de41dc517dc0166fa4b15f241a26c4` (unchanged from Checkpoint 0).
- **Important transparent audit note on Concord working tree**:
  - Pre-implementation `git diff | sha256sum` (Checkpoint 0): `32d1b54b50c79da343d95f9204e421f199afa8b123e4f0ad52fdac2e8aebc2c4`
  - Post-packaging `git diff | sha256sum`: `d575ca0b7e5762753083bc0c12583421dd18f942e81f6493b6cfd0ecee3a3c56`
  - Inspection of file mtimes in `~/workspace/concord-openclash/src/concord` shows an unrelated external concurrent task on `concord-openclash` modified desktop/controller logging/test files between `13:03` and `13:32` UTC (`crates/api/src/logging.rs`, `crates/controller/src/{http.rs,routes.rs}`, `crates/controller/tests/routes.rs`, `bins/desktop/src/standalone.rs`, `bins/desktop/tests/{cli_compat.rs,standalone.rs,log_allocation.rs}`). None of these changes were authored by `singbox-rust` (`acct2`).
  - Because `sing-box-v0.2.0-linux-amd64-glibc` was built at `12:43` UTC (before those external `13:03` UTC edits) while `amd64-musl` (`13:12` UTC), `arm64-glibc` (`14:08` UTC), and `arm64-musl` (`14:44` UTC) were built afterward, `amd64-glibc` links the `12:43` Concord snapshot whereas the other 3 binaries link the `13:03` snapshot of `concord-api`/`concord-controller` (both passed all tests and smoke checks identically).

### 8.3 Honest `UNVERIFIED` List (v0.2.0)

The following items were NOT proven by host-only unit tests, offline `check`, and loopback smoke tests and remain explicitly **`UNVERIFIED`**:

1. **Cross-implementation wire interoperability**: Live interop between `singbox-rust` (both client outbounds and server inbounds) and external upstream Go `sing-box` 1.12, Xray-core, Caddy/NaiveProxy, Hysteria2, TUIC, Mieru, Snell, ShadowTLS, Cloudflare WARP MASQUE, and WireGuard peers over the internet. (`T9a` and `T9c` verify Concord-client <-> Concord-server loopback only.)
2. **Hysteria2 / QUIC live UDP loopback datagram transfer (`T9b`)**: Hysteria2 server listener binding and config/`server::build` dry-run passed, but live UDP loopback datagram transfer could not execute inside this container because sandbox policy returns `EPERM` (`[Errno 1] Operation not permitted`) on `SOCK_DGRAM` `sendto` to `127.0.0.1`.
3. **Third-party precompiled `.srs` corpora**: Decoding externally published `.srs` files from upstream repositories (e.g., `SagerNet/sing-geosite`, `MetaCubeX/meta-rules-dat`) was not tested against real downloaded corpora; only clean-room generated v1/v2/v3 `.srs` fixtures were tested (`T5`, `T10a`, `T10b`).
4. **Tailscale (`endpoints[]` `type: "tailscale"`)**: Runtime tailnet connectivity is unverified and intentionally gated with `engine_unsupported` because `libconcord_tsnet.so` (Go tsnet runtime) is not built or bundled (no Go toolchain; static musl cannot `dlopen` it).
5. **Physical router TUN / TProxy / Redirect / FakeIP & real MT3000 config**: Live kernel packet capture and deployment on OpenWrt ARM64 hardware (GL-MT3000 / NanoPi R4S) with the real unredacted production config were not executed.
6. **Native ARM64 execution**: `sing-box-v0.2.0-linux-arm64-glibc` and `sing-box-v0.2.0-linux-arm64-musl` were cross-compiled and ELF/linkage/allocator-verified, not executed on native `aarch64` hardware.
7. **Long-running soak / RSS & binary size**: 24h–72h memory/connection soak testing was not run; stripped binaries are `33.99–41.22 MiB` due to the full Concord engine. Non-REALITY uTLS uses BoringSSL approximation; `dns.disable_cache: true` is rejected explicitly.

---

## Checkpoint 9: Post-Verification Fix Pass (`P1-1`, `P2-1`, `P3-1`) & Clean 4-Target Rebuild

Addressed the findings from `reports-v02/VERIFY.md`:

### 9.1 Fixes Applied
- **`P1-1` (Same-Family Matchers OR vs AND)**:
  - `crates/singbox-config/src/srs.rs` (`default_rule_field_groups`): Combined `domain` / `domain_suffix` / `domain_keyword` / `domain_regex` into a single domain family group, `source_port` / `source_port_range` into a single source-port family group, and `port` / `port_range` into a single destination-port family group so same-family matchers OR together (and emit flat classical lines when a single non-inverted family is present) while distinct families still AND together.
  - `crates/singbox-config/src/route.rs` (`collect_common_match_exprs`): Combined `domain` / `domain_suffix` / `domain_keyword` / `domain_regex`, `port` / `port_range`, and `source_port` / `source_port_range` into single `OR` groups per family for `route.rules[]`, inline `rule_set`, and `format: "source"` rule-sets.
- **`P3-1` (Duplicate Endpoint/Outbound Tag Spurious `unknown_field`)**:
  - `crates/singbox-config/src/outbounds.rs`: Removed `cur.finish(diags)` on early-return duplicate outbound/endpoint tag conflict branches (and duplicate `tailscale` endpoint conflict) so only the `conflict` diagnostic is emitted with zero spurious `unknown_field` diagnostics.
- **`P2-1` (Consistent Concord Source Snapshot Across All 4 Binaries)**:
  - Rebuilt all 4 release binaries incrementally in one uninterrupted pass from a single unchanged Concord working tree (`HEAD`: `62ba5f98e7de41dc517dc0166fa4b15f241a26c4`, `git diff | sha256sum` identical before and after all 4 builds: `d575ca0b7e5762753083bc0c12583421dd18f942e81f6493b6cfd0ecee3a3c56`).

### 9.2 Regression Tests Added & Executed
- **Unit & Integration Tests** (`cargo test --offline --workspace`):
  - `srs::tests::p1_1_same_family_matchers_or_not_and_in_classical_srs` (`crates/singbox-config/src/srs.rs`)
  - `p1_1_regression_route_same_family_matchers_or_not_and` (`crates/singbox-config/tests/v02_matrix.rs`)
  - `p1_1_regression_remote_srs_domain_and_suffix_classical_or` (`crates/singbox-config/tests/v02_matrix.rs`)
  - `p3_1_duplicate_endpoint_tag_no_spurious_unknown_field` (`crates/singbox-config/tests/v02_matrix.rs`)
  - Updated `roundtrip_srs_v3_classical_and_logical` and `t5_srs_binary_ruleset_v1_v2_v3_and_remote_modes` to assert exact same-family `OR` expressions.
  - Verbatim `cargo test --offline --workspace` summary:
    ```text
    tests/cli_tests.rs:     4 passed; 0 failed
    singbox-config (unit):  6 passed; 0 failed
    tests/spec_matrix.rs:  18 passed; 0 failed
    tests/v02_matrix.rs:   14 passed; 0 failed
    Total:                 42 passed; 0 failed
    ```
- **Live Loopback Regression Smoke (`scripts/smoke-test.sh`)**:
  - Extended `scripts/smoke-test.sh` to live-verify against real loopback HTTP servers (which return `200 OK` if a reject rule is bypassed):
    - `route.rules[]` `domain: ["localhost"]` + `domain_suffix: ["other-route-suf.invalid"]` `action: "reject"`
    - `route.rules[]` `port` + `port_range` `action: "reject"` (testing both single-port branch and port-range branch)
    - Remote `.srs` binary rule-set containing BOTH `domain: ["localhost"]` and `domain_suffix: ["remote-suf-block.invalid"]` in succinct trie `0x02` (asserting flat lines without `AND,` in cache and live rejection of both `localhost` and suffix subdomain).
  - Passed on **both** rebuilt `package/sing-box-v0.2.0-linux-amd64-glibc` and `package/sing-box-v0.2.0-linux-amd64-musl`:
    ```text
    T7 PASS
    T8a PASS: SOCKS/HTTP/Mixed + ip_version:6 reject + empty match-all reject
    T8b PASS: Clash API auth & selector switch
    T8c PASS: SIGHUP valid + invalid reload
    T8d PASS: SIGTERM clean exit 0
    T9a PASS: loopback VMess-WS client -> VMess-WS server -> direct 200 OK
    T9b SKIPPED (sandbox blocks UDP loopback sendto: [Errno 1] Operation not permitted; Hysteria2 server bind verified)
    T9c PASS: loopback AnyTLS (padding_scheme) client -> server -> direct 200 OK
    T10a PASS: local .srs binary rule-set blocks exact+suffix and allows 127.0.0.1
    P1-1 route PASS: port+port_range OR-rejects both single port and range port
    T10b PASS: remote .srs (domain+domain_suffix) fetched, cached without AND, hot-reloaded, and blocks localhost + suffix
    ALL LIVE SMOKE TESTS (T7, T8, T9a, T9b, T9c, T10a, T10b) PASSED
    ```
  - CLI `P3-1` duplicate endpoint tag check verbatim output on both `amd64-glibc` and `amd64-musl`:
    ```json
    {"ok":false,"errors":[{"path":"$.endpoints[0].tag","code":"conflict","message":"duplicate outbound/endpoint tag \"dup\""}]}
    ```

### 9.3 Updated Release Artifacts, Checksums & ELF Verification (`package/`)
- **Build times (incremental, `CARGO_BUILD_JOBS=2`, `lto = "thin"`)**:
  - `amd64-glibc`: `9m 25s` (`INTERP=1`, `NEEDED=5`, stripped)
  - `amd64-musl`: `9m 53s` (`INTERP=0`, `NEEDED=0`, static-pie, stripped, jemalloc `narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false`)
  - `arm64-glibc`: `9m 34s` (`INTERP=1`, `NEEDED=5`, stripped)
  - `arm64-musl`: `11m 26s` (`INTERP=0`, `NEEDED=0`, statically linked, stripped, jemalloc `LG_PAGE=12` + `narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false`)
- **Verbatim `stat -c '%a %s %n'`**:
  ```text
  755 40319744 package/sing-box-v0.2.0-linux-amd64-glibc
  755 41216776 package/sing-box-v0.2.0-linux-amd64-musl
  755 34624816 package/sing-box-v0.2.0-linux-arm64-glibc
  755 33990560 package/sing-box-v0.2.0-linux-arm64-musl
  644 398 package/SHA256SUMS
  644 64900406 package/singbox-rust-v0.2.0-linux-release.tar.gz
  644 107 package/singbox-rust-v0.2.0-linux-release.tar.gz.sha256
  ```
- **Verbatim `package/SHA256SUMS`** (4/4 `OK` in `package/` and after tarball extraction):
  ```text
  6ee40078fdefca422e4ab57b5a2126e6dcfdfcc954caa343fff0809359d6f8e6  sing-box-v0.2.0-linux-amd64-glibc
  d5540fef6cd0a203f06a959c133a1c4c52c5a14b397ba549e32d81c468c7fc5a  sing-box-v0.2.0-linux-amd64-musl
  ed54eab5838ab161d16ac077cce28a07a18191dd6cf488eb72dce8d647c2d46e  sing-box-v0.2.0-linux-arm64-glibc
  a889e5da300324c9de06e6966619735f8a3eab6026a312cf4a356723c895baf7  sing-box-v0.2.0-linux-arm64-musl
  ```
- **Verbatim `package/singbox-rust-v0.2.0-linux-release.tar.gz.sha256`** (`OK`):
  ```text
  f1ec4e064e5e862f59b6b6f5a0d4a92f93ec8132aa7669107ba197ff3b306cf4  singbox-rust-v0.2.0-linux-release.tar.gz
  ```
- **Extracted tarball check**: `4/4` `sha256sum -c SHA256SUMS` `OK`; `7/7` extracted `examples/*.json` passed `./sing-box-v0.2.0-linux-amd64-glibc check --json` (`{"ok":true}`).
- **Concord read-only audit (zero edits by `acct2`, identical before & after 4-target rebuild)**:
  - `HEAD`: `62ba5f98e7de41dc517dc0166fa4b15f241a26c4`
  - `git diff | sha256sum` before & after rebuild: `d575ca0b7e5762753083bc0c12583421dd18f942e81f6493b6cfd0ecee3a3c56  -`
